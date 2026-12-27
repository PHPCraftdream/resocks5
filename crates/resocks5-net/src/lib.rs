//! `resocks5-net` — a reusable proxy networking toolkit.
//!
//! These are the building blocks the `resocks5` proxy server is assembled
//! from, factored out so they can be used independently:
//!
//! - [`connect`] — upstream connectors for SOCKS5, HTTP CONNECT, and
//!   HTTPS (TLS-wrapped CONNECT) proxies, plus stream plumbing: bidirectional
//!   tunnelling, TCP keepalive, proxy-string parsing, and TLS ClientHello
//!   fragmentation for DPI evasion.
#![cfg_attr(
    feature = "pool",
    doc = "- [`pool`] — a pre-connect TCP pool that keeps warm sockets to each",
    doc = "  upstream, plus a per-upstream concurrency cap (the default `pool` feature)."
)]
//! - [`progress`] — confirmed-write-progress plumbing: the
//!   [`FlushProgress`](progress::FlushProgress) counter sink and the
//!   [`ProgressReportingWriter`](progress::ProgressReportingWriter)
//!   wrapper that reports accepted bytes into it. Shared by the
//!   tunnel, TLS, and pool layers; no TLS-specific logic.
#![cfg_attr(
    feature = "rating",
    doc = "- [`rating`] — a sand-rating model: every upstream has an accumulator",
    doc = "  that grows on failures and decays over time; the rotator picks",
    doc = "  upstreams with weight inversely proportional to current sand, so",
    doc = "  bad upstreams are deprioritised without ever being fully excluded."
)]
#![cfg_attr(
    feature = "rotator",
    doc = "- [`rotator`] — weighted-random rotation over a set of upstreams,",
    doc = "  driven by [`rating`]."
)]
//! - [`types`] — the shared proxy descriptors ([`types::ProxyConfig`],
//!   [`types::ProxyProtocol`]).
//! - [`error`] — the typed [`ConnectError`] returned by the public
//!   connect/pool API, with [`Stage`] and timeout-kind discriminators and
//!   the structured [`ProtocolViolation`] behind `ConnectError::Protocol`.
//!
//! - [`server`] — inbound SOCKS5/HTTP CONNECT framing with host-supplied authentication.
#![cfg_attr(
    feature = "mcp-jack",
    doc = "- [`mcp_jack`] — online management over the mcp-jack protocol (signed",
    doc = "  requests, admin keys). Not MCP: plain MCP clients cannot talk to it."
)]
//!
//! The crate carries no application concerns — no config-file format, logging
//! sink, or proxy account storage; those live in the `resocks5` binary. The one
//! thing it stores is the key registry of the opt-in `mcp_jack` module, in a
//! directory the host names.

// Every public item carries rustdoc. Enforced in CI by the `doc` job
// (RUSTDOCFLAGS=-D warnings). Kept at `warn` here so a local `cargo build`
// isn't noisy — only `cargo doc` surfaces it.
#![warn(missing_docs)]

pub use error::{
    socks5_rep_description, ConnectError, ProtocolViolation, SecureAuthError, Stage, TimeoutKind,
};

#[cfg(feature = "rotator")]
#[path = "session/chain/mod.rs"]
pub mod chain;
pub mod connect;
pub mod error;
/// HTTP proxy-header authentication shared by the inbound server and the
/// upstream HTTP connector: the header-value helpers (always built) and,
/// for feature `secure-auth`, the `Resocks5-Secure` scheme (one
/// `secure_auth` protocol message per round, base64-encoded) with the
/// in-memory [`Pipe`] that runs a stream-oriented exchange over those
/// rounds.
#[path = "session/auth/http_auth.rs"]
mod http_auth;
#[cfg(feature = "mcp-jack")]
pub mod mcp_jack;
#[cfg(feature = "pool")]
#[path = "session/pool/mod.rs"]
pub mod pool;
#[path = "session/progress.rs"]
pub mod progress;
#[cfg(feature = "rating")]
#[path = "session/rating/mod.rs"]
pub mod rating;
#[cfg(feature = "rotator")]
#[path = "session/rotator/mod.rs"]
pub mod rotator;
#[cfg(feature = "secure-auth")]
#[path = "session/auth/secure_auth/mod.rs"]
pub mod secure_auth;
pub mod server;
#[cfg(feature = "test-instrumentation")]
#[path = "session/testing/mod.rs"]
pub mod testing;
pub mod types;

#[cfg(all(test, feature = "test-instrumentation"))]
#[path = "session/testing/perf.rs"]
mod perf;
#[cfg(all(test, feature = "test-instrumentation"))]
#[path = "session/testing/perf_cases.rs"]
mod perf_cases;

#[cfg(all(test, feature = "test-instrumentation"))]
#[path = "session/testing/perf_cow.rs"]
mod perf_cow;
