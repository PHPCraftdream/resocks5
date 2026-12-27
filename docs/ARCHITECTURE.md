# Architecture

The full user reference is [REFERENCE.md](REFERENCE.md). It is embedded in
`resocks5 --help` and `resocks5 config` and covers every command, field,
default and limit. The README has quick scenarios; this document describes
how the code is put together.

A standalone proxy is already an account policy, `direct: true`: both
inbound protocols call `establish_direct` without touching the rotator.
Starting without upstreams is allowed when an enabled direct user exists;
anonymous and pool users never get direct access automatically. The global
`allowed_clients` is checked before the handshake, the per-user one when the
secret is looked up (before an init claim); the two rules intersect. The
settings are a snapshot from the cwd, and changing them requires a restart.

This document explains how `resocks5` is put together — the request-flow,
the upstream-selection model, the safety nets, and where each concern lives
in the codebase. Read it once and the `.rs` files map onto a coherent system
instead of looking like a pile of code.

## Repository layout

A Cargo workspace with two crates:

| Crate | Role |
|---|---|
| **`resocks5-net`** | Reusable proxy networking toolkit. Knows nothing about KTAV, logging, or authentication. Public modules: `connect`, `pool`, `rating`, `rotator`, `types`, and with the `mcp-jack` feature `mcp_jack` (online management). |
| **`resocks5`** | The CLI binary. Wires `resocks5-net` together with config parsing, Argon2 auth, logging, and the SOCKS5/HTTP listener. |

The split is deliberate: anybody building a different proxy product can
depend on `resocks5-net` and bring their own application layer.

## Request flow

For every accepted client connection:

```text
client TCP                                          target host
   │
   ▼
┌───────────────────────────────────────────────┐
│ 1. Protocol detect                            │   first byte: 0x05 → SOCKS5
│    (server/handle/)                           │   first byte: ASCII alpha → HTTP CONNECT
└────────────────────┬──────────────────────────┘
                     ▼
┌───────────────────────────────────────────────┐
│ 2. Authenticate                               │   secure auth (0x80 / Resocks5-Secure), else
│    (auth/state/, both handlers)               │   clear text (0x02 / Basic), else anonymous;
│                                               │   one stored Argon2id secret for all methods
└────────────────────┬──────────────────────────┘
                     │
              ┌──────┴──────┐
              ▼             ▼
       direct user?    pool user (default)
              │             │
              ▼             ▼
┌────────────────┐  ┌──────────────────────────────────────────────┐
│ establish_     │  │ 3. Pick route                               │
│ direct         │  │    - resolve cached full chain via gates    │
│                │  │    - otherwise lazy weighted ChainPlan      │
│ TcpStream::    │  │      ranked candidates from independent     │
│ connect from   │  │      rotators                              │
│ server's IP    │  │    IPv6 targets prefer the IPv6 exit set    │
└───────┬────────┘  │    Connect outer gate, then chain hops      │
        │          │ 4. Connect through selected chain           │
        │          │    - pre-warmed TCP to outer gate or exit    │
        │          │    - per-node permits held for tunnel life   │
        │          │    - connect_chain applies pool accounting   │
        │          │    - ChainPlan::record_failure()             │
        │          │    - ChainPlan::record_success()             │
        │          │    - AtCapacity → no upstream penalty        │
        │          └──────────────────┬───────────────────────────┘
        │                             │
        └──────────────┬──────────────┘
                       ▼
┌───────────────────────────────────────────────┐
│ 5. Tunnel                                     │   tunnel_with_timeouts:
│    (connect/tunnel.rs)                        │     - bidirectional copy
│                                               │     - idle timeout
│                                               │     - hard lifetime cap
│   On the first write: if it looks like a TLS  │     - half-close aware
│   ClientHello and tls_fragment.enabled, split │
│   it across small TCP segments.               │
└────────────────────┬──────────────────────────┘
                     ▼
                target host
```

## Sand-rating: how an upstream is chosen

`resocks5` does **not** use a binary circuit breaker. The soft sand-rating
layer never excludes an upstream: failed upstreams are *demoted* and their
weight converges back on its own as they recover. A separate hard layer,
quarantine, does exclude upstreams after repeated hard failures and probes
them back in (see below).

### State (per upstream)

```text
struct Sand { level: f64, last: Instant }
```

Two scalars per upstream: how much sand is in the bucket, and when we last
touched it. Everything is computed lazily on read — no background tick is
ever needed.

### Transitions

| Event | Update |
|---|---|
| read | `level ← level · exp(−Δt / τ)` (exponential decay since `last`) |
| failure | read; then `level ← min(SAND_MAX, level + FAIL_PENALTY)` |
| success | read; then `level ← level · SUCCESS_FACTOR` |

Where `τ = HALF_LIFE / ln 2` so that level halves every `HALF_LIFE` seconds
of silence.

### Selection weight

```

weight = exp(−K · level)        with  K = ln(1/MIN_WEIGHT) / SAND_MAX
```

`weight ∈ [MIN_WEIGHT, 1]`. A fresh upstream gets weight 1; a fully-saturated
upstream gets weight `MIN_WEIGHT > 0` — never zero. The rotator draws
upstreams with probability proportional to weight; in one client request it
draws an entire weighted-random permutation (Efraimidis–Spirakis) so the
fallback walk never revisits the same upstream.

The permutation sorts `ln(-ln(U)) - ln(weight)` ascending. This preserves
the ranking of `U^(1/weight)` without underflow or clamping small positive
weights. Random keys are generated under the ratings mutex; sorting runs
after that lock is released.

### Three desired properties — and how they fall out

| Property | Why it holds |
|---|---|
| "Out of the whole pool, always" | `weight > 0` always → no upstream is ever excluded. The MIN_WEIGHT floor is the built-in probe. |
| "All bad → all equal" | Equal `level` ⇒ equal weight ⇒ uniform probability. So a global outage degrades to uniform random selection. |
| "Worse → less often, never zero" | Monotonicity of `exp(−K·level)` plus the floor. |

### Convergence — why state cannot run away

Four predicates protect the model:

1. **Hard clamp** at `SAND_MAX` after every failure — `level` cannot exceed
   the ceiling regardless of failure rate.
2. **Floor at `SAND_MAX * 1e-6`** — negligible residuals snap to zero.
   This relative threshold preserves behavior when sand units are rescaled.
3. **Closed-form lazy decay** — `s · exp(−Δt / τ)` from a monotonic `Instant`.
   No accumulated discretization error; untouched cells decay to zero in
   bounded time.
4. **Bounded weights** — `weight ∈ [MIN_WEIGHT, 1]` ⇒ `Σweights ≥ N · MIN_WEIGHT > 0`,
   so division by zero in selection is structurally impossible.

Under a sustained failure rate `λ` (failures/sec), the steady-state level is

```

level* = min(SAND_MAX, λ · FAIL_PENALTY · τ)
```

i.e. clamped, bounded, and falling — the model is a damped feedback loop,
not an open one.

### Quarantine: dead upstreams leave the rotation

Sand only lowers a weight; the floor `MIN_WEIGHT` keeps a dead upstream
selectable forever, and `pick_order` is a permutation of *all* upstreams, so
when the live ones are skipped (cap reached) the walk reaches the dead ones and
pays a connect timeout each. The quarantine (`QuarantinePolicy`, `network.quarantine_*`)
is the hard layer on top:

- A **hard failure** (`is_hard_failure` in `establish_connection/route.rs`: TCP
  connect refused or timed out, TLS handshake to the proxy failed, credentials
  refused, a reply that is not the proxy's protocol) counts toward
  `quarantine_threshold` consecutive failures. A stalled or refused CONNECT is
  *not* hard: a dead destination looks identical, and a healthy proxy must not
  be punished for it. Any success resets the count.
- At the threshold the upstream is **quarantined** for `quarantine_initial_sec`
  and omitted from `pick_order`, from `pick`, and from the sticky cache hits,
  as long as at least one upstream is healthy. When none is, the quarantine is
  ignored so selection never runs dry.
- When the period ends the upstream is on **probation**. It still stays out of
  every client order; instead `take_probes` hands it to a background check (one
  TCP connect, bounded by `connect_timeout_sec`, one at a time per upstream via a
  lease). Reachable → back in rotation; unreachable → quarantined again for
  double the length, up to `quarantine_max_sec`. No client request ever waits on
  a probe.

Each rotator indexes pending checks by deadline and slot. A request with
no due slot checks one cached deadline under the ratings lock, without a
full scan or a detached task. Reindexing a changed deadline costs O(log N);
claiming K due slots costs O(K log N) including restoration of slot order.
Checks remain demand-driven. Weighted selection still snapshots O(N) keys;
only the ordering and materialization of candidates are lazy.

Failures that land while an upstream is already quarantined (requests that
started before the trip) are ignored, so they cannot inflate the backoff.

The picture survives restarts. `ProxyRotator::health` exports each upstream's
state, quarantine time left (a duration, never a wall-clock time), trips and
failure streak; `restore_health` puts them back (`Quarantined` for the
remainder, anything else non-healthy on probation at once, remainder capped by
`quarantine_max_sec`). The application owns the file and the clock:
`server/health` saves `resocks5.health.ktav` when the picture changes and at
shutdown, and at start subtracts the downtime from each remaining time before
restoring, then starts the due probes. Sand weights are not persisted — they
decay within seconds anyway.

### Code map

| Concern | File |
|---|---|
| Quarantine state machine and `QuarantinePolicy` | `crates/resocks5-net/src/session/rating/quarantine.rs` |
| `Sand` cell state machine | `crates/resocks5-net/src/session/rating/sand.rs` |
| `RatingPolicy` (knobs + derived constants) | `crates/resocks5-net/src/session/rating/policy.rs` |
| Weighted index / weighted permutation | `crates/resocks5-net/src/session/rating/select.rs` |
| Deterministic small RNG (splitmix64) | `crates/resocks5-net/src/session/rating/rng.rs` |
| `Ratings` integrator (Mutex + cells + RNG) | `crates/resocks5-net/src/session/rating/mod.rs` |

## The TCP pool and `AtCapacity`

`crates/resocks5-net/src/session/pool/proxy_pool/mod.rs` keeps two things per upstream
`(host, port)`:

1. A bounded queue of pre-warmed TCP sockets (master switch `pool.enabled`).
2. A per-upstream `Semaphore` capping in-flight connections.

When `pool.acquire(proxy)` cannot acquire a permit, it returns an
**`AtCapacity`** error — a distinct type so callers can downcast and
distinguish capacity-rejects from real connect/handshake failures.

This matters for sand: a capacity-reject is *our* load, not the upstream's
fault, so the rotator's `should_record_failure(err)` skips sanding when it
sees an `AtCapacity` downcast. Without that distinction, a busy server
would punish its own healthy upstreams during traffic spikes.

## Gate chains

A proxy entry's leading-star count sets its rank: zero stars is an ordinary
exit; one through 255 stars are gate levels 1..255; more than 255 are
invalid. Each present level contributes exactly one gate, in descending
rank order, followed by exactly one ordinary exit and target. Gaps are
allowed, and one star retains the original gate meaning. Gates alone do not
form a route. For example, `***user:pass@h1:1080 / *h3:1080 / h4:1080`
means server -> h1 -> h3 -> h4 -> target, with level 2 absent.

`GateLevels` supplies rank-specific rotators. A lazy weighted Cartesian
`ChainPlan` enumerates candidates, accounts for success and failure by
`ChainStage`, and marks attributed dead nodes to skip their subtrees without
enumerating descendants. Sticky routes are not held in `ChainPlan`: the
application caches a successful complete-chain config on the exit rotator;
`GateLevels::resolve` resolves it to the matching node rotators. Every hop
has independent sand and quarantine state. Chain and ordinary-route
fallback share `network.max_upstream_attempts`, reserving at least one
attempt for ordinary-exit fallback. Fallback bypasses gates and never dials
a target directly. `network.max_per_upstream` holds permits through the
whole tunnel lifetime for every node. Startup probes and the pre-connect
pool apply only to the outermost gate level and exits; a probe for an inner
quarantined gate traverses the healthy outer prefix.

The SDK exposes the hop walk without any of this policy: `dial_chain` opens its
own TCP connection, `connect_chain` adds pool accounting, and `dial_chain_over`
runs the same hops over a stream the caller already owns (for example one from
Tor), connected to `ProxyConfig::outermost()`. All three attribute errors by
`ChainStage`. Every SOCKS5 reply is validated strictly: a non-zero reserved byte
or an empty bound domain is a `ProtocolViolation` counted against the upstream.

Inbound framing lives in the SDK too (`server::accept`, used by both listeners).
Its opt-in `ServerOptions::strict_http`
default to the permissive behaviour the application relies on and the application
does not enable them; hosts such as pluggable-transport front ends do.

`server/connect/establish_connection` obtains picks from the plan and passes
complete-chain configs to `connect_chain`. `ChainPlan::record_failure` and
`ChainPlan::record_success` account for outcomes. `ChainStage::Connect` attributes
the outer TCP connection. `Hop(i)` is node i tunnelling to node i+1: hard
upstream-down failures attribute node i; ambiguous failures softly penalize
both adjacent nodes. `Target` attributes the exit. `ConnectError::is_upstream_down`
distinguishes hard transport/TLS/auth failures from target-dependent
handshake failures; `counts_against_upstream` excludes local capacity errors.


## Direct (bypass) users

A user with `direct: true` in `users.ktav` bypasses the entire pool: the
server itself opens a `TcpStream` straight to the target. This is meant for
trusted internal users or for emergency fallback when the pool is empty.
Anonymous clients never get the direct path — it requires authentication.

Direct traffic is capped by a separate semaphore (`max_concurrent_direct`)
so a burst of bypass requests cannot drown the global pool.

Security notes:

- Direct **leaks the server's real IP** to every target the bypass user
  connects to.
- DNS for the target is resolved by the server, not by an upstream — DNS
  queries leak through the server's configured resolver.

These are documented in `print_config_docs.rs` and the README so users
opt in knowingly.

## TLS ClientHello fragmentation

When `tls_fragment.enabled`, the server inspects the *first* outgoing
record on the upstream socket. If it looks like a TLS ClientHello, the
record is split into small TCP segments (`fragment_size` bytes each,
optional `delay_ms` between them). `TCP_NODELAY` is enabled on the socket
so the OS won't merge the fragments back via Nagle.

Effective against per-segment DPI scanners that try to read SNI from a
single packet. Not effective against stateful DPI with full-stream
reassembly — fragmentation alone is no silver bullet.

Implementation: `crates/resocks5-net/src/connect/tls/tls_fragment/mod.rs`.

## Safety nets — every place a tunnel can stall

| Defense | Knob | Lives in |
|---|---|---|
| Connect timeout to upstream | `network.connect_timeout_sec` | `pool/proxy_pool/mod.rs` |
| SOCKS5 / CONNECT handshake timeout | `network.handshake_timeout_sec` | `establish_connection/` |
| Per-upstream concurrency cap | `network.max_per_upstream` | `pool/proxy_pool/mod.rs` (Semaphore) |
| Tunnel idle timeout | `network.tunnel_idle_timeout_sec` | `connect/tunnel.rs` |
| Tunnel hard lifetime | `network.tunnel_max_lifetime_sec` | `connect/tunnel.rs` |
| TCP keepalive on both legs | `network.tcp_keepalive_sec` | `connect/util/tcp_keepalive.rs` |
| Client-side protocol budget | `network.client_protocol_timeout_sec` | both handlers |
| Max in-flight clients (global) | `network.max_concurrent_clients` | `server/run_server.rs` |
| Max in-flight direct (bypass) | `network.max_concurrent_direct` | `server/run_server.rs` |
| Max upstream attempts per request | `network.max_upstream_attempts` | `establish_connection/` |

Every one of these exists because of a real production failure mode.
Defaults are picked conservatively; `resocks5 config` documents each one.

## Concurrency model

- Single Tokio multi-thread runtime.
- One task per accepted client (`server/run_server.rs`), bounded by the
  `max_concurrent_clients` semaphore at accept-time.
- The log channel is a bounded `mpsc::channel<ELog>(2048)`. On overflow the
  hot path drops via `try_send` rather than blocking — the proxy never
  stalls because logs are slow.
- The pool refill tasks are one per unique `(host, port)`, spawned at
  startup. They use a `Notify` so they wake the instant a slot frees up.

## Auth

`handle_client` builds `ServerOptions` from the config (`auth.allow_anonymous`,
`auth.secure_only`) and calls `server::accept_with` with
`AuthMethods::secure(&peer_store, decoy)`. The server picks the strongest
method the client offers:

1. **Secure auth** (`resocks5_net::secure_auth`): SOCKS5 method 0x80, or the
   HTTP scheme `Resocks5-Secure` — the same messages, one per `407` round on
   a kept-alive connection, base64 in `Proxy-Authorization` /
   `Proxy-Authenticate`. The server's last token rides on the `200` as
   `Proxy-Authenticate: Resocks5-Secure <b64>` so the client completes the
   mutual proof. A `Pipe` (flush-delimited, in-memory duplex) runs the same
   stream-oriented exchange over the HTTP rounds, capped at `MAX_ROUNDS`.
2. **Clear text**: SOCKS5 0x02 (RFC 1929), HTTP Basic, while
   `allow_cleartext` is on (it is off under `auth.secure_only`). The password
   is verified through `SecretStore::check_password`.
3. **Anonymous**: SOCKS5 0x00 / HTTP without credentials, only with
   `auth.allow_anonymous`. `auth.secure_only` overrides it.

A client with no acceptable method gets `[5, 0xFF]` or a keep-alive `407`
listing the enabled schemes (`Resocks5-Secure`, then `Basic realm="resocks5"`
when clear text is on); a refusal or the round cap is a `407` with
`Connection: close`. Status 403 stays an access denial, not a challenge
(RFC 9110 §15.5.8).

### One secret per user

- `users[].hash` is an Argon2id v19 PHC string: salt, parameters and the
  32-byte key `K = Argon2id(password, salt)`. New secrets use
  the cost of `auth.argon2` (default `KdfParams::DEFAULT`: 19 MiB, 2 passes,
  1 lane); stored secrets keep their own parameters.
- Secure auth: the server sends salt, parameters and a nonce; the client
  derives K and returns an HMAC proof; the server answers with its own proof.
  The server never runs Argon2 for it and never sees the password.
- Clear text: the server derives `Argon2id(password, salt, params)` and
  compares it with K in constant time. The same stored secret therefore
  serves both, over SOCKS5 and over HTTP, and switching protocol or method
  never breaks an account.
- `AuthState::peer_store(ip)` is the per-connection `SecretStore`: it applies
  the user's `allowed_clients` rule, so a filtered, unknown or disabled name
  is answered like a wrong password (the secure path with a process-local
  decoy, the clear-text path without deriving) and can never claim an init
  account.
- Password and policy changes are not hot-applied: users are a startup
  snapshot, so a CLI or users-file change requires a server restart. The
  only runtime update is the init claim below.

The SDK's anonymous-only entry point has no applicable authentication
challenge and refuses access with 403. A malformed non-UTF-8 authorization
header gets 400. The application has a secure method and still advertises it.

### Flood bounds

- Parsed secrets are shared within the startup snapshot. Updating a claimed
  secret publishes the stored and parsed forms together. This trades memory
  per account for avoiding repeated PHC decoding. The SDK store contract
  still requires an owned secret for a secure exchange.
- The blocking job owns its derivation permit until it exits; cancelling the
  async waiter does not admit another computation prematurely.
- The verified-password index holds one expiry record per cached tag. The
  SDK client key cache uses a separate bounded owner index and FIFO order.
  Both have expected constant-time lookups and logarithmic index updates.

- Secure auth costs the server HMACs only; the client pays for Argon2.
- `PeerStore::check_password` overrides the SDK default: a verified-credential
  cache (HMAC tags under a per-process key; 4096 entries, 300 s TTL; only
  `Accepted` inserts; invalidated when the stored secret changes) sits in
  front of the derivation, so clients that send Basic on every request do
  not re-derive.
- A miss that derives takes a slot from the process-wide server-side
  `DerivationLimiter` (half of the cores, at least one), waits at most a
  second and is refused (`Rejected`) instead of queued when none frees up.
  The secure client side has its own limiter, so a flood of inbound
  clear-text checks cannot starve outbound derivations.
- An unknown, disabled or filtered name derives nothing: a short fixed sleep
  keeps its timing in the order of a real check.

### Init claim

The `hash == "init"` sentinel implements claim-on-first-login, by any method
and over any protocol. Secure enrollment: the first client seals its K under
an ephemeral X25519 exchange. Clear text: the server derives a fresh secret
from the presented password (an empty password never claims). Either way the
server re-checks the sentinel under `claim_lock`, merges the secret into the
current users file under the cross-process lock, and publishes it.
Concurrent claims serialize — exactly one winner, the others are denied.

### Upstream authentication

A SOCKS5 entry with `user:password` offers `[0x80, 0x02]` and the upstream
picks; `secure_only` (entry suffix `;secure_only` or
`upstream_auth.secure_only`) offers only 0x80. An HTTP/HTTPS entry sends
Basic in its first CONNECT, as 0.4.x did (3proxy answers an unauthenticated
CONNECT with `407` + `Connection: close`, so probing first would never reach
it); a `secure_only` HTTP entry sends a credential-less probe, requires
`Resocks5-Secure` among the offered schemes and runs the exchange over the
same kept-alive connection, verifying the final token of the `200`.

## Config files

Three KTAV files in the working directory, all auto-created on first run
with sensible defaults:

- `resocks5.main.ktav` — server settings (port, auth, logging, pool,
  network/sand-rating, TLS fragmentation, banned patterns)
- `resocks5.proxy_list.ktav` — upstream proxy lists, grouped by transport
  and IP family
- `resocks5.users.ktav` — client users; managed by `resocks5 users …`,
  never edit by hand

The server also writes `resocks5.health.ktav` itself (the saved quarantine
picture of the upstreams, see `network.health_save_sec`); it is not
configuration.

`resocks5 config` prints the authoritative field reference. The default main
template includes `##` comments. CLI mutations and first-login claims read
one users document under the inter-process lock, resolve the account index
against that snapshot and apply `ktav::edit` to the same source. The edited
text goes through the existing atomic writer, not `ktav::to_file`. Adding
an account replaces only the `users` array using its original value tree;
unsupported edits fail before writing rather than dropping comments or
unknown fields. Initial creation and generated health snapshots still use
full-document writes.

## Online management (mcp-jack)

`resocks5_net::mcp_jack` (feature `mcp-jack`) puts a `ToolSet` behind the
`JackLayer` of the mcp-jack crate: the layer verifies the signature, answers
the protocol's own `jack.*` tools and signs every answer; the endpoint behind
it answers `tools/list` and `tools/call` and checks the administrator flag.
It is not MCP.

Everything a connection is served with lives in one `Routes` value
(`server/connect/routes.rs`), built from the three config files. The accept
loop takes the current one per connection, so a reload is a swap: open tunnels
keep the routes they started with, health moves into the new rotators by group
name, and the pool forgets addresses that left the lists. A change made through
a tool is first built into `Routes` and only then written, so a config that
could not start a server never reaches the disk. A restart ends the accept loop
and runs `run_server_inner` again in the same process.

The tools and the listener are in `server/bootstrap/mcp_jack/`, the
`resocks5 mcp-jack` commands in `cli/mcp_jack/`.

## Background server

`resocks5 start` spawns the bare server detached, in the settings directory,
with `RESOCKS5_BACKGROUND` set so that it serves before any upstream is
configured. Every server holds `resocks5.run.lock` for its whole life and
announces itself in `resocks5.run`; `stop` writes `resocks5.stop` with the
pid, which the server polls (`cli/service/`). Files instead of signals or a
socket, so Windows and Unix behave alike. `restart` builds `Routes` from the
configs first and only then stops the running server.

## Testing strategy

- Unit tests inline (`#[cfg(test)] mod tests`) cover each module.
- Rating-model tests live in `crates/resocks5-net/src/session/rating/` and include
  property-style assertions: chi-square on uniform distribution, χ²-ish
  bounds on bad-upstream pick rate, simulated convergence over 100k iters.
- The `default_main_round_trips_through_ktav` and
  `default_main_has_no_type_tags` tests in `config/load_or_init.rs` catch
  KTAV serializer drift (e.g. a regression where integers get re-tagged).
- `examples/connect_through_proxy.rs` is the public-API smoke test for
  `resocks5-net` — the example compiles under `cargo clippy --all-targets`
  in CI, so a breaking change to the library shows up as a build failure
  here before users hit it.

## Where to start when reading the source

1. `crates/resocks5/src/main.rs` — wiring; reads the configs and assembles
   everything.
2. `crates/resocks5/src/server/run_server.rs` — accept loop, listener,
   permits.
3. `crates/resocks5/src/server/connect/establish_connection/` — the heart of
   upstream selection (sticky cache, gates, sand-rated rotator,
   `should_record_failure`).
4. `crates/resocks5-net/src/session/rating/` — the math of sand-rating.
5. `crates/resocks5-net/src/session/pool/proxy_pool/mod.rs` — the pool and
   `AtCapacity`.

Everything else hangs off these five.
