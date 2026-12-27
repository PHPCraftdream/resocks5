use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::mpsc;

use crate::auth;
use crate::cli::service::instance::{unix_now, Instance, Record};
use crate::config::{self, AllowedClients};
use crate::logger::{self, ELog};
use crate::server;
use crate::server::connect::routes::{
    rating_policy, Control, Cut, Limits, Live, Routes, ServerExit,
};
use resocks5_net::chain::GateLevels;
use resocks5_net::connect::parse_proxy_str;
use resocks5_net::rotator::ProxyRotator;
use resocks5_net::types::{ProxyConfig, ProxyProtocol};

use super::log_drain::{shutdown_log_drain, spawn_log_drain};

/// Decide whether startup should abort for lack of a usable route.
///
/// `no_usable_route` must be computed WITHOUT counting gate rotators:
/// gates are meaningless without a plain v4/v6 upstream to tunnel to
/// (see [`has_usable_route`]). Returns `true` (bail) when there is no
/// usable route AND no enabled direct user — i.e. no client could
/// possibly route traffic. Returns `false` when at least one enabled
/// direct user exists, which means the server can still be useful even
/// without upstreams.
pub(crate) fn should_bail_no_upstreams(
    no_usable_route: bool,
    users: &crate::config::UsersConfig,
) -> bool {
    if !no_usable_route {
        return false;
    }
    let has_active_direct = users.users.iter().any(|u| u.is_enabled && u.direct);
    !has_active_direct
}

/// Whether at least one plain (non-gate) upstream rotator exists.
///
/// A gate rotator does NOT count: the gates phase tunnels each gate
/// together with an entry from the v4/v6 rotators, so a gates-only
/// configuration has no route at all and every client request would fail
/// at request time. Direct-enabled users are handled separately by
/// [`should_bail_no_upstreams`].
pub(crate) fn has_usable_route(has_v4_rotator: bool, has_v6_rotator: bool) -> bool {
    has_v4_rotator || has_v6_rotator
}

/// Parse one upstream list, printing a warning for every line that was
/// dropped because it failed to parse. The warning names the list and the
/// 1-based line number only — never the line's text, which can carry
/// `user:pass` credentials.
///
/// Entries keep their parsed `user`/`password`. A SOCKS5 entry upgrades
/// automatically (method 0x80 offered first, 0x02 after it, the upstream
/// picks); an HTTP/HTTPS entry sends Basic in its first request, as 0.4.x
/// did. `;secure_only` on an entry — or the global
/// `upstream_auth.secure_only` switch — forces our-method-only for it.
pub(crate) fn parse_proxy_list(
    list_name: &str,
    list: &[String],
    proto: ProxyProtocol,
    upstream_secure_only: bool,
) -> Vec<ProxyConfig> {
    let (parsed, failed) = parse_proxy_list_checked(list, proto, upstream_secure_only);
    for line_no in &failed {
        // A malformed `;secure_only` flag gets its own message; everything
        // else is the generic parse failure. Both redact the entry.
        if let Some(line) = list.get(line_no - 1) {
            if split_secure_only_option(line).is_err() {
                println!(
                    "warning: {list_name}[{line_no}]: malformed `;secure_only` option — \
                     line skipped (entry redacted)"
                );
                continue;
            }
        }
        println!("{}", skipped_line_message(list_name, *line_no));
    }
    parsed
}

/// Pure part of [`parse_proxy_list`]: parsed configs plus the 1-based
/// numbers of dropped lines. `#` comment lines are skipped silently (the
/// parser rejects them by design).
///
/// A parsed entry keeps its `user`/`password`. A SOCKS5 entry upgrades
/// automatically (0x80 offered first, 0x02 after it); an HTTP/HTTPS entry
/// sends Basic in its first request, as 0.4.x did. The per-entry
/// `;secure_only` flag or the global `upstream_secure_only` switch forces
/// our-method-only (`ProxyConfig::secure_only()`): the dial then fails
/// before any password byte when the upstream offers nothing but clear
/// text. A 0.4.x `;gssapi=` entry is dropped with a warning (GSSAPI was
/// removed in 0.5.0).
pub(crate) fn parse_proxy_list_checked(
    list: &[String],
    proto: ProxyProtocol,
    upstream_secure_only: bool,
) -> (Vec<ProxyConfig>, Vec<usize>) {
    let mut parsed = Vec::with_capacity(list.len());
    let mut failed = Vec::new();
    for (idx, line) in list.iter().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        // 0.4.x GSSAPI entries cannot be honored any more (GSSAPI was
        // removed in 0.5.0): drop them with a clear warning. The old
        // `;gssapi=` guard applies: non-empty right side without `:`.
        if let Some((entry, service)) = line.rsplit_once(";gssapi=") {
            if !service.is_empty() && !service.contains(':') {
                match parse_proxy_str(entry, proto) {
                    Ok(config) => {
                        println!(
                            "warning: upstream {}:{}: `;gssapi=` is no longer supported \
                             (GSSAPI was removed in 0.5.0) — entry dropped",
                            config.host, config.port
                        );
                        failed.push(idx + 1);
                    }
                    // The generic skipped-line message covers it.
                    Err(_) => failed.push(idx + 1),
                }
                continue;
            }
        }
        let (entry, secure_only) = match split_secure_only_option(line) {
            Ok(split) => split,
            // Fail-closed: an entry whose auth policy we cannot parse
            // must not be dialed.
            Err(()) => {
                failed.push(idx + 1);
                continue;
            }
        };
        match parse_proxy_str(entry, proto) {
            Ok(config) => parsed.push(apply_upstream_auth(
                config,
                secure_only,
                upstream_secure_only,
            )),
            Err(_) => failed.push(idx + 1),
        }
    }
    (parsed, failed)
}

/// Split the trailing `;secure_only` flag off a proxy-list line. Anything
/// following the flag is malformed (`;secure_only=yes`): the auth policy
/// cannot be parsed, so the entry must be dropped.
pub(super) fn split_secure_only_option(line: &str) -> Result<(&str, bool), ()> {
    match line.rsplit_once(";secure_only") {
        Some((entry, "")) => Ok((entry, true)),
        Some(_) => Err(()),
        None => Ok((line, false)),
    }
}

/// Resolve the outbound auth policy: the per-entry `;secure_only` flag and
/// the global `upstream_auth.secure_only` switch both force
/// our-method-only; otherwise the entry keeps its parsed credentials and
/// the SDK upgrades it automatically.
pub(super) fn apply_upstream_auth(
    config: ProxyConfig,
    entry_secure_only: bool,
    global_secure_only: bool,
) -> ProxyConfig {
    if entry_secure_only || global_secure_only {
        config.secure_only()
    } else {
        config
    }
}

// The two address families are separate rotators but share fallback routes.
pub(crate) fn validate_cross_group_auth(v6: &[ProxyConfig], v4: &[ProxyConfig]) -> Result<()> {
    if v6.is_empty() || v4.is_empty() {
        return Ok(());
    }
    fn account(
        p: &ProxyConfig,
    ) -> (
        std::mem::Discriminant<ProxyProtocol>,
        &str,
        u16,
        Option<&str>,
        Option<&str>,
    ) {
        (
            std::mem::discriminant(&p.protocol),
            &p.host,
            p.port,
            p.user.as_deref(),
            p.password.as_deref(),
        )
    }
    let policies: std::collections::HashMap<_, _> =
        v6.iter().map(|p| (account(p), p.secure_only)).collect();
    if v4.iter().any(|p| {
        policies
            .get(&account(p))
            .is_some_and(|secure| *secure != p.secure_only)
    }) {
        anyhow::bail!("conflicting secure_only settings for an upstream in both address groups");
    }
    Ok(())
}

#[test]
fn mixed_address_groups_cannot_weaken_authentication() {
    let plain = ProxyConfig::socks5("h", 1).with_auth("u", "p");
    let strict = plain.clone().secure_only();
    let a = std::slice::from_ref(&plain);
    let b = std::slice::from_ref(&strict);
    assert!(validate_cross_group_auth(a, b).is_err());
    assert!(validate_cross_group_auth(b, a).is_err());
    assert!(validate_cross_group_auth(b, b).is_ok());
}

/// Diagnostic for one dropped line. Deliberately receives only the list
/// name and line number: the raw line can be `user:pass@host:port`, and
/// credentials must never reach the log.
pub(super) fn skipped_line_message(list_name: &str, line_no: usize) -> String {
    format!(
        "warning: {list_name}[{line_no}]: failed to parse proxy entry — line skipped (entry redacted)"
    )
}

/// Which routing group an owned proxy entry belongs to. A trait, not a
/// direct `ProxyConfig` field read, so the clone-free partitioning and
/// gate-rank grouping helpers can be tested with a clone-counting stand-in.
pub(crate) trait GateSplit {
    fn is_gate(&self) -> bool;
    fn gate_level(&self) -> u8;
}

impl GateSplit for ProxyConfig {
    fn is_gate(&self) -> bool {
        self.is_gate
    }
    fn gate_level(&self) -> u8 {
        self.gate_level
    }
}

/// Split owned upstream entries into (plain v6, plain v4, gates) by
/// MOVING each entry into exactly one group — no clone of any plain
/// descriptor, so `host`/username/password Strings are never copied
/// just to have their originals dropped (review R8-07: the previous
/// `iter().filter().cloned()` pass deep-copied every plain entry right
/// before the originals were consumed and discarded).
///
/// Group composition and relative order match the previous construction
/// exactly: plains keep their source-list order, and gates collect as
/// v6-list gates first, then v4-list gates (the previous
/// `all_v6.into_iter().chain(all_v4)` gate order). Still O(N).
pub(crate) fn partition_proxy_groups<P: GateSplit>(
    all_v6: Vec<P>,
    all_v4: Vec<P>,
) -> (Vec<P>, Vec<P>, Vec<P>) {
    let mut v6 = Vec::with_capacity(all_v6.len());
    let mut gates = Vec::new();
    for proxy in all_v6 {
        if proxy.is_gate() {
            gates.push(proxy);
        } else {
            v6.push(proxy);
        }
    }
    let mut v4 = Vec::with_capacity(all_v4.len());
    for proxy in all_v4 {
        if proxy.is_gate() {
            gates.push(proxy);
        } else {
            v4.push(proxy);
        }
    }
    (v6, v4, gates)
}

/// Ordered map keys make gaps explicit and rotator construction deterministic.
pub(crate) fn group_gate_levels<P: GateSplit>(
    gates: Vec<P>,
) -> std::collections::BTreeMap<u8, Vec<P>> {
    let mut levels = std::collections::BTreeMap::new();
    for gate in gates {
        levels
            .entry(gate.gate_level())
            .or_insert_with(Vec::new)
            .push(gate);
    }
    levels
}
/// Every rotator: all gate levels, then v6 and v4 exits.
///
/// Test-only since health saving needs each rotator's group name.
#[cfg(test)]
pub(super) fn all_rotators(
    gates: &GateLevels,
    exits: &[Option<Arc<ProxyRotator>>],
) -> Vec<Arc<ProxyRotator>> {
    gates
        .iter()
        .map(|(_, rotator)| Arc::clone(rotator))
        .chain(exits.iter().filter_map(Option::as_ref).map(Arc::clone))
        .collect()
}

/// Rotators dialed directly by the pool path: outermost gate, then exits.
pub(crate) fn directly_dialed_rotators(
    gates: &GateLevels,
    exits: &[Option<Arc<ProxyRotator>>],
) -> Vec<Arc<ProxyRotator>> {
    gates
        .iter()
        .take(1)
        .map(|(_, rotator)| Arc::clone(rotator))
        .chain(exits.iter().filter_map(Option::as_ref).map(Arc::clone))
        .collect()
}

/// `cb_*` key names found in the raw main-config text, in file order.
/// Pure so the detection is unit-testable; matching is deliberately textual
/// (ktav drops unknown keys during deserialize without reporting them): a key
/// line starts (after indentation) with `cb_` and contains `:`. Quoted values
/// such as banned patterns never match.
pub(super) fn obsolete_cb_keys(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("cb_")?;
            let (name, _) = rest.split_once(':')?;
            Some(format!("cb_{}", name.trim()))
        })
        .collect()
}

/// Startup warning for settings this binary no longer understands.
fn warn_obsolete_cb_keys() {
    let Ok(text) = std::fs::read_to_string(crate::config::MAIN_PATH) else {
        return;
    };
    let ignored = obsolete_cb_keys(&text);
    if !ignored.is_empty() {
        println!(
            "warning: {} contains settings this version ignores (unknown keys): {}\n\
             These obsolete `cb_*` circuit-breaker knobs have NO effect. \
             Remove them from the `network:` section.",
            crate::config::MAIN_PATH,
            ignored.join(", ")
        );
    }
}

/// `gssapi_*` key names found in the raw main-config text, in file order.
/// Pure so the detection is unit-testable; matching is deliberately textual
/// (ktav drops unknown keys during deserialize without reporting them): a
/// key line starts (after indentation) with `gssapi_service:` or
/// `gssapi_protection:` and contains `:`.
pub(super) fn obsolete_gssapi_keys(text: &str) -> Vec<String> {
    const PREFIXES: [&str; 2] = ["gssapi_service", "gssapi_protection"];
    text.lines()
        .filter_map(|line| {
            let trimmed = line.trim_start();
            PREFIXES.iter().find_map(|prefix| {
                trimmed
                    .strip_prefix(prefix)?
                    .starts_with(':')
                    .then(|| (*prefix).to_string())
            })
        })
        .collect()
}

/// Startup warning for settings this binary no longer understands.
fn warn_obsolete_gssapi_keys() {
    let Ok(text) = std::fs::read_to_string(crate::config::MAIN_PATH) else {
        return;
    };
    let ignored = obsolete_gssapi_keys(&text);
    if !ignored.is_empty() {
        println!(
            "warning: {} contains settings this version ignores: {}\n\
             GSSAPI support was removed in 0.5.0; remove these keys from the `auth:` section.",
            crate::config::MAIN_PATH,
            ignored.join(", ")
        );
    }
}

/// Single validation point for allowed_clients at startup: compiling
/// the global rule and AuthState::build (including each user's rules).
/// Called in `run_server_inner` BEFORE the route-bailout and
/// spawn_log_drain, so an invalid string yields a contextual
/// allowed_clients error even with no upstreams and is not masked by
/// the "no upstream proxies" message. Made pub(crate) as a seam for
/// a focused test of the validation path.
pub(crate) fn validate_allowed_clients(
    cfg_main: &crate::config::MainConfig,
    users: &crate::config::UsersConfig,
) -> anyhow::Result<(Arc<AllowedClients>, Arc<auth::AuthState>)> {
    let allowed_clients = Arc::new(
        crate::config::compile_allowed_clients(&cfg_main.allowed_clients)
            .map_err(|e| anyhow::anyhow!("{}: allowed_clients: {e}", crate::config::MAIN_PATH))?,
    );
    let auth = Arc::new(auth::AuthState::build(
        &cfg_main.auth,
        users,
        crate::config::USERS_PATH,
    )?);
    Ok((allowed_clients, auth))
}

/// Admission sanity at startup: refuse to serve a configuration that no
/// client could ever enter — no users configured AND anonymous access off
/// (either because `allow_anonymous` is false or because `secure_only`
/// silences it).
pub(crate) fn validate_admission(auth: &crate::auth::AuthState) -> anyhow::Result<()> {
    let admits_anonymous = auth.allow_anonymous && !auth.secure_only;
    if !admits_anonymous && auth.is_empty() {
        anyhow::bail!(
            "no users are configured and anonymous access is off, so no client could ever \
             connect (auth.allow_anonymous: {}{}).\n\
             \n\
             Create a user with `resocks5 users add <name>` (or `resocks5 users add-init <name>`),\n\
             or set `auth.allow_anonymous: true` in `{}` (and unset `auth.secure_only`\
             if you need anonymous access).",
            auth.allow_anonymous,
            if auth.secure_only {
                ", auth.secure_only: true"
            } else {
                ""
            },
            crate::config::MAIN_PATH
        );
    }
    Ok(())
}

/// `auth.secure_only` silences anonymous access: the combination is legal
/// but the anonymous setting has no effect, so warn.
pub(crate) fn secure_only_conflict(auth: &crate::auth::AuthState) -> bool {
    auth.secure_only && auth.allow_anonymous
}

/// One server run: everything from reading the configs to the end of the
/// accept loop. A restart calls it again.
pub(super) async fn run_server_inner(
    cut: &Arc<Cut>,
    instance: Option<&Arc<Instance>>,
) -> Result<ServerExit> {
    let configs = config::load_or_init()?;
    let cfg_main = &configs.main;

    warn_obsolete_cb_keys();
    warn_obsolete_gssapi_keys();

    // Every config is validated here, before the log drain or a listener
    // exists.
    let routes = Routes::build(&configs)?;

    for pattern in &cfg_main.banned_patterns {
        println!("Banned pattern: {}", pattern);
    }
    routes.print_upstreams();

    // Bounded log channel — under sudden bursts (e.g. cache_hits=true
    // on a flood) the producer falls back to dropping via `try_send`
    // rather than growing memory or blocking the hot path. 2048 slots
    // is generous for non-pathological log volumes.
    let (log_sender, log_receiver) = mpsc::channel::<ELog>(2048);
    let logger: Arc<logger::Logger> =
        Arc::new(logger::Logger::new(log_sender, cfg_main.log.clone()));

    // Async drain of the log channel.
    //
    // `println!`/`eprintln!` take `stdout().lock()` (a `std::sync::Mutex`)
    // and do a synchronous `write()` syscall — on a slow tty or a
    // pipe whose reader is stalled (journald, tee, etc.) that blocks
    // the entire Tokio worker thread. We instead write via
    // `tokio::io::stdout()`/`stderr()`, whose `write_all().await`
    // yields to the runtime: the worker is free to drive other tasks
    // while the kernel finishes the write.
    let file_log_cfg = cfg_main.file_log.clone();
    let log_drain = spawn_log_drain(log_receiver, file_log_cfg);
    let local_addr = format!("{}:{}", cfg_main.listen_host, cfg_main.port);

    println!();
    println!("port:{}", cfg_main.port);
    println!();

    // Pre-connect TCP pool for the outermost gate and each plain exit rotator;
    // inner gates are dialed only after the outer hop has completed.
    let pool = Arc::new(resocks5_net::pool::ProxyPool::new(
        cfg_main.pool.clone(),
        Duration::from_secs(cfg_main.network.connect_timeout_sec),
        cfg_main.network.max_per_upstream,
    ));
    if pool.enabled() {
        let mut count = 0usize;
        for r in routes.direct_rotators() {
            for proxy in r.all_proxies() {
                pool.spawn_refill_for(proxy.clone());
                count += 1;
            }
        }
        logger.lifecycle(move || {
            format!(
                "TCP pool enabled: {} refill task(s), {} spare/proxy, {}s max session age",
                count, cfg_main.pool.spare_per_proxy, cfg_main.pool.max_session_age_sec,
            )
        });
    }

    {
        let rp = rating_policy(&cfg_main.network);
        logger.lifecycle(move || {
            format!(
                "sand rating: half_life={}s penalty={} max={} min_weight={} success_factor={} enabled={}",
                rp.half_life_sec, rp.fail_penalty, rp.sand_max, rp.min_weight, rp.success_factor, rp.enabled()
            )
        });
    }

    // Dead upstreams of the previous run go straight to quarantine/probation.
    // Every rotator is saved and restored, each under its routing group's
    // name, so one endpoint in two groups keeps two health cells. Only the
    // directly dialed rotators (outermost gate + exits) get the post-restore
    // probes: an inner gate is reachable only through its prefix, and a
    // direct probe would falsely re-quarantine it.
    let mut health = HealthKeeper::default();
    let health_found = health.start(cfg_main, &routes, &pool, &logger);

    // In the background: the listener must bind at once, a refused
    // connection makes browsers mark the proxy failed for a long time.
    // A saved health picture already says who was dead, and one connect at the
    // very first instant after a restart can fail for reasons of the host
    // (network not settled yet), so with a picture the check is skipped.
    if cfg_main.network.quarantine_threshold > 0 && !health_found {
        tokio::spawn(quarantine_unreachable_at_start(
            routes.direct_rotators(),
            pool.clone(),
            logger.clone(),
            Duration::from_secs(cfg_main.network.connect_timeout_sec.clamp(1, 3)),
        ));
    }

    let live = Arc::new(Live::new(routes));
    let limits = Arc::new(Limits::new(&cfg_main.network));
    let control = Arc::new(Control::new(cut.clone()));
    let health = Arc::new(tokio::sync::Mutex::new(health));

    let management = super::mcp_jack::start(super::mcp_jack::Parts {
        main: cfg_main.clone(),
        live: live.clone(),
        pool: pool.clone(),
        limits: limits.clone(),
        control: control.clone(),
        health: health.clone(),
        logger: logger.clone(),
    })
    .await?;

    let stopper = instance.map(|instance| {
        let (instance, control) = (instance.clone(), control.clone());
        tokio::spawn(async move {
            loop {
                let drop_connections = instance.stop_requested().await;
                control.request(ServerExit::Stop { drop_connections });
            }
        })
    });
    let announce = instance.map(|instance| {
        let instance = instance.clone();
        let routes = live.load();
        let record = Record {
            pid: std::process::id(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            management: management
                .as_ref()
                .map_or_else(String::new, |m| m.address.to_string()),
            started: unix_now(),
            upstreams: routes.groups().iter().map(|(_, r)| r.len()).sum(),
            accounts: routes.auth.users_count(),
            ..Record::default()
        };
        move |listen: std::net::SocketAddr| {
            instance.ready(&Record {
                listen: listen.to_string(),
                ..record
            });
        }
    });

    let result = server::run_server(
        live.clone(),
        &local_addr,
        &logger,
        pool.clone(),
        limits,
        control,
        move |address| {
            if let Some(announce) = announce {
                announce(address);
            }
        },
    )
    .await;
    if let Some(stopper) = stopper {
        stopper.abort();
    }
    // Tunnels kept over a restart would keep this pool refilling.
    if matches!(result, Ok(ServerExit::Restart { .. })) {
        for rotator in live.load().direct_rotators() {
            for proxy in rotator.all_proxies() {
                pool.forget(proxy);
            }
        }
    }

    // The management listener is closed before a restart binds it again.
    if let Some(management) = management {
        management.stop().await;
    }
    health.lock().await.finish().await;

    // Flush whatever is still queued — run_server's own shutdown lines
    // included — before the runtime tears down: drop the last
    // `Arc<Logger>` (closing the channel) and join the drain task with
    // a bounded wait. Tunnels kept over a restart still hold the logger;
    // their drain task then lives on with them.
    if matches!(result, Ok(ServerExit::Restart { .. })) {
        drop(logger);
        drop(log_drain);
    } else {
        shutdown_log_drain(logger, log_drain).await;
    }
    result
}

/// The health saver of the routes in use.
#[derive(Default)]
pub(crate) struct HealthKeeper {
    saver: Option<server::health::HealthSaver>,
    groups: Vec<server::health::HealthGroup>,
}

impl HealthKeeper {
    /// Saves the health of `routes` from now on. `true` when a saved picture
    /// was put back.
    pub(crate) fn start(
        &mut self,
        cfg_main: &crate::config::MainConfig,
        routes: &Routes,
        pool: &Arc<resocks5_net::pool::ProxyPool>,
        logger: &Arc<logger::Logger>,
    ) -> bool {
        self.groups = routes.health_groups();
        if cfg_main.network.health_save_sec == 0 || cfg_main.network.quarantine_threshold == 0 {
            return false;
        }
        let (saver, found) = server::health::start(
            self.groups.clone(),
            routes.direct_rotators(),
            pool.clone(),
            std::path::PathBuf::from(crate::config::HEALTH_PATH),
            Duration::from_secs(cfg_main.network.health_save_sec),
            Duration::from_secs(cfg_main.network.connect_timeout_sec.clamp(1, 3)),
            logger.clone(),
        );
        self.saver = Some(saver);
        found
    }

    /// Writes the last picture and stops saving.
    pub(crate) async fn finish(&mut self) {
        if let Some(saver) = self.saver.take() {
            saver
                .finish(
                    &self.groups,
                    std::path::Path::new(crate::config::HEALTH_PATH),
                )
                .await;
        }
    }
}

/// Right after startup: one TCP connect to every upstream, all at once,
/// bounded by `timeout`. Unreachable ones get quarantined, so clients after
/// a restart soon stop drawing a dead upstream; background probes bring
/// them back once they answer.
async fn quarantine_unreachable_at_start(
    rotators: Vec<Arc<ProxyRotator>>,
    pool: Arc<resocks5_net::pool::ProxyPool>,
    logger: Arc<logger::Logger>,
    timeout: Duration,
) {
    let mut checks = tokio::task::JoinSet::new();
    for rotator in rotators {
        let pool = pool.clone();
        let logger = logger.clone();
        checks.spawn(async move {
            // At capacity (our own load) the start-up check defers: the
            // upstream is neither probed nor quarantined (review P2 №5).
            for event in rotator
                .probe_all_with(timeout, move |proxy| pool.reserve_permit(proxy).ok())
                .await
            {
                if let resocks5_net::rotator::ProbeEvent::QuarantinedAtStart {
                    proxy,
                    quarantined_for,
                    reason,
                } = event
                {
                    logger.proxy_failure(|| {
                        format!(
                            "Upstream {} is unreachable at startup ({}) - quarantined for {}s",
                            crate::server::print_cfg(&proxy),
                            reason,
                            quarantined_for.as_secs()
                        )
                    });
                }
            }
        });
    }
    while checks.join_next().await.is_some() {}
}
