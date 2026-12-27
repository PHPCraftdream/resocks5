use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::task::JoinSet;

use crate::logger::Logger;
use crate::server::connect::routes::{Control, Limits, Live, ServerExit};
use crate::server::handle_client;
use resocks5_net::connect::tcp_keepalive::set_keepalive;
use resocks5_net::pool::ProxyPool;

/// Grace period for in-flight tunnels to finish after Ctrl+C before
/// the runtime is torn down. Long enough that an open browser request
/// in the middle of streaming gets its EOF; short enough not to make
/// shutdown feel hung.
const SHUTDOWN_DRAIN_SEC: u64 = 30;

/// True when the handler failed only because a peer dropped the
/// connection (reset / aborted / broken pipe — Windows os error
/// 10054/10053, Unix ECONNRESET/ECONNABORTED/EPIPE). Looks through the
/// whole error chain, so typed `ConnectError::Io` wrappers count too.
fn is_peer_disconnect(e: &anyhow::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
    e.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| matches!(io.kind(), ConnectionReset | ConnectionAborted | BrokenPipe))
    })
}

/// `Instant::now() + secs` that cannot panic the accept loop: a config
/// value near `u64::MAX` seconds has no representable `Instant` offset,
/// so the deadline clamps to a far-future instant instead. Validation
/// rejects such values at startup; this is the second line of defence.
fn deadline_after_now(secs: u64) -> tokio::time::Instant {
    const FAR_FUTURE_SEC: u64 = 100 * 365 * 24 * 3600;
    let now = tokio::time::Instant::now();
    now.checked_add(Duration::from_secs(secs))
        .unwrap_or_else(|| now + Duration::from_secs(FAR_FUTURE_SEC))
}

pub(crate) async fn run_server(
    live: Arc<Live>,
    local_addr: &str,
    logger: &Arc<Logger>,
    pool: Arc<ProxyPool>,
    limits: Arc<Limits>,
    control: Arc<Control>,
    ready: impl FnOnce(std::net::SocketAddr),
) -> anyhow::Result<ServerExit> {
    let listener = TcpListener::bind(local_addr).await?;
    ready(listener.local_addr()?);
    let local_addr_for_log = local_addr.to_string();
    logger.lifecycle(move || {
        format!(
            "Server started on {} (SOCKS5 + HTTP CONNECT auto-detected per connection)",
            local_addr_for_log
        )
    });
    let auth = live.load().auth.clone();
    let users_n = auth.users_count();
    let allow_anon = auth.allow_anonymous;
    logger.lifecycle(move || match (users_n == 0, allow_anon) {
        (true, true) => "Auth: anonymous-only (no users configured)".into(),
        (true, false) => "Auth: REJECT-ALL (allow_anonymous=false and no users configured) \
                          — every client will be rejected; either set allow_anonymous=true \
                          or add a user"
            .into(),
        (false, true) => format!(
            "Auth: optional ({} user(s) configured, anonymous also allowed)",
            users_n
        ),
        (false, false) => format!(
            "Auth: required ({} user(s) configured, anonymous disallowed)",
            users_n
        ),
    });

    let max_clients = limits.max_clients;
    logger.lifecycle(move || {
        format!(
            "Concurrency: max {} simultaneous client tunnels (excess rejected)",
            max_clients
        )
    });
    let max_direct = limits.max_direct;
    logger.lifecycle(move || {
        format!(
            "Direct cap: max {} simultaneous bypass tunnels (excess rejected after auth)",
            max_direct
        )
    });

    // Active per-connection tasks. JoinSet lets us drain them on
    // shutdown without polling — `join_next().await` resolves as each
    // task finishes.
    let mut tasks: JoinSet<()> = JoinSet::new();

    // SIGTERM — what `docker stop` and Linux service managers send
    // before SIGKILL — must trigger the same graceful drain as Ctrl+C.
    // Registered once, OUTSIDE the accept loop: tokio restores a
    // signal's default disposition once its last stream drops, so a
    // per-iteration stream would leave windows where an arriving
    // SIGTERM hard-kills the process instead of draining. `recv()` is
    // cancel-safe, so re-polling the single stream from the select!
    // below every iteration is the documented pattern. On non-unix the
    // placeholder keeps the select! arm shape identical everywhere.
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(not(unix))]
    let mut sigterm = ();

    let exit = loop {
        // Drop already-finished tasks from the set every loop iteration
        // so it doesn't grow unboundedly with completed handlers. (The
        // permit-via-Semaphore enforces the live cap, but this keeps
        // memory tight.)
        while let Some(res) = tasks.try_join_next() {
            report_finished_task(logger, res);
        }

        tokio::select! {
            // Bias accept toward listening rather than to the shutdown
            // signal so a steady stream of clients can't starve the
            // Ctrl+C check — `select!` does that round-robin by default.
            res = listener.accept() => {
                let (client_stream, _) = match res {
                    Ok(pair) => pair,
                    Err(e) => {
                        // Transient accept errors (EMFILE, kernel hiccup,
                        // peer that connected and instantly RST'd) must
                        // NOT take down the server. Log and keep serving.
                        // Brief sleep prevents a tight busy-loop on
                        // persistent failures (e.g. global FD exhaustion).
                        logger.connection_error(
                            || format!("accept() failed: {} — continuing", e),
                        );
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };

                // The routes this connection is served with; a reload does
                // not change them under it.
                let routes = live.load();

                // Global filter: right after accept, BEFORE spawn,
                // nodelay/keepalive and the permit. Peer is TCP only;
                // fail-closed if the address is unavailable.
                let peer = client_stream.peer_addr().ok().map(|a| a.ip());
                if peer.is_none_or(|ip| !routes.allowed_clients.matches(ip)) {
                    logger.connection_error(|| {
                        format!(
                            "client IP {peer:?} rejected by global allowed_clients — \
                             dropping new connection"
                        )
                    });
                    drop(client_stream);
                    continue;
                }

                let client_deadline = deadline_after_now(routes.network.client_protocol_timeout_sec);

                // TCP_NODELAY on the accepted client — SOCKS5/HTTP
                // handshake is ~5 tiny writes; Nagle would add ~40 ms
                // each. Free latency win.
                let _ = client_stream.set_nodelay(true);
                // Keepalive on client side too, so the kernel handles
                // dead clients without our application-layer code
                // having to detect it.
                let _ = set_keepalive(&client_stream, routes.network.tcp_keepalive_sec);

                // Non-blocking permit acquisition: at capacity we drop
                // the new connection immediately rather than queueing,
                // which would translate the load spike into latency.
                let permit = match limits.clients.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        logger.connection_error(|| {
                            format!(
                                "Concurrent client cap reached ({}) — \
                                 dropping new connection",
                                max_clients
                            )
                        });
                        drop(client_stream);
                        continue;
                    }
                };

                let logger_clone = logger.clone();
                let pool_clone = pool.clone();
                let direct_limiter_clone = limits.direct.clone();
                let mut cut = control.cut_signal();
                tasks.spawn(async move {
                    let _permit = permit;
                    let allowed = Some(routes.allowed_clients.clone());
                    let served = async {
                        if let Err(e) = handle_client(
                            client_stream,
                            &routes.auth,
                            &routes.gates,
                            &routes.v6,
                            &routes.v4,
                            &logger_clone,
                            &routes.banned,
                            &pool_clone,
                            &routes.frag,
                            &routes.network,
                            routes.tls.as_deref(),
                            &direct_limiter_clone,
                            &allowed,
                            client_deadline,
                        )
                        .await
                        {
                            if is_peer_disconnect(&e) {
                                logger_clone.client_disconnect(
                                    || format!("Error handling connection: {}", e),
                                );
                            } else {
                                logger_clone.connection_error(
                                    || format!("Error handling connection: {}", e),
                                );
                            }
                        }
                    };
                    // Dropping the handler closes both ends of the tunnel.
                    tokio::select! {
                        () = served => {}
                        _ = cut.changed() => {}
                    }
                });
            }

            _ = tokio::signal::ctrl_c() => {
                log_shutdown_trigger(logger, tasks.len(), "Ctrl+C");
                break ServerExit::Stop {
                    drop_connections: false,
                };
            }

            // SIGTERM (unix only — `sigterm_fired` never resolves
            // elsewhere) takes exactly the same path: this arm just
            // falls through to the shared listener-close + bounded-drain
            // sequence after the loop.
            _ = sigterm_fired(&mut sigterm) => {
                log_shutdown_trigger(logger, tasks.len(), "SIGTERM");
                break ServerExit::Stop {
                    drop_connections: false,
                };
            }

            exit = control.requested() => {
                match exit {
                    ServerExit::Stop { .. } => {
                        log_shutdown_trigger(logger, tasks.len(), "management stop");
                    }
                    ServerExit::Restart { .. } => {
                        logger.lifecycle(|| "Restarting on a management request…".to_string());
                    }
                }
                break exit;
            }
        }
    };

    // Close the listener immediately so no new client can sneak in.
    drop(listener);

    // A restart does not wait for open tunnels: they finish on their own,
    // unless the request has cut them already (`Control::request`).
    if let ServerExit::Restart { .. } = exit {
        tasks.detach_all();
        return Ok(exit);
    }

    // Drain active handlers with a deadline. After it expires whatever
    // is still running gets aborted by the runtime when this function
    // returns (the JoinSet drops, all its tasks are cancelled).
    let drain = async {
        while let Some(res) = tasks.join_next().await {
            report_finished_task(logger, res);
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(SHUTDOWN_DRAIN_SEC), drain).await;
    logger.lifecycle(|| "Shutdown complete.".to_string());
    Ok(exit)
}

/// Inspect one finished connection-handler task instead of discarding
/// its `Result`. A panic in `handle_client` unwinds past the handler's
/// own `connection_error` logging, so this `JoinError` is the only
/// trace it leaves. Cancellation is deliberately silent: it is the
/// expected outcome of the drain-timeout path dropping the `JoinSet`,
/// and nothing aborts individual tasks before that point.
fn report_finished_task(logger: &Logger, res: Result<(), tokio::task::JoinError>) {
    match res {
        Ok(()) => {}
        Err(e) if e.is_cancelled() => {}
        Err(e) => logger.connection_error(|| format!("connection handler task panicked: {e}")),
    }
}

/// One log line naming the signal that started the shared shutdown
/// sequence (Ctrl+C everywhere, SIGTERM on unix). Both select! arms
/// call this so the wording cannot drift between the two triggers;
/// everything after their `break` — listener close, the bounded tunnel
/// drain, the final lifecycle lines — is shared, unchanged code.
fn log_shutdown_trigger(logger: &Logger, active_tunnels: usize, signal: &str) {
    logger.lifecycle(|| {
        format!(
            "Received {signal} — closing listener, draining \
             {active_tunnels} active tunnel(s) (up to {} s)…",
            SHUTDOWN_DRAIN_SEC
        )
    });
}

/// Shutdown future for the SIGTERM select! arm. On unix this resolves
/// when SIGTERM is delivered; elsewhere it never resolves (Windows has
/// no SIGTERM-equivalent console event, and Ctrl+C already has its own
/// arm), so the arm is dead weight there but keeps the select! shape
/// identical on every platform — tokio's select! cannot cfg-gate a
/// branch itself. `Signal::recv` is cancel-safe; `pending` trivially so.
#[cfg(unix)]
async fn sigterm_fired(sigterm: &mut tokio::signal::unix::Signal) {
    sigterm.recv().await;
}

#[cfg(not(unix))]
async fn sigterm_fired(_: &mut ()) {
    std::future::pending::<()>().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logger::{ELog, LogConfig};
    use tokio::sync::mpsc;

    #[test]
    fn peer_disconnect_is_recognised_through_the_error_chain() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
        ] {
            assert!(is_peer_disconnect(&anyhow::Error::new(Error::from(kind))));
            let wrapped = anyhow::Error::new(Error::from(kind)).context("while tunnelling");
            assert!(is_peer_disconnect(&wrapped), "{kind:?} behind context");
            let typed = anyhow::Error::new(resocks5_net::ConnectError::Io {
                stage: resocks5_net::Stage::Handshake,
                endpoint: None,
                source: Error::from(kind),
            });
            assert!(is_peer_disconnect(&typed), "{kind:?} behind ConnectError");
        }
    }

    #[test]
    fn other_errors_are_not_peer_disconnects() {
        use std::io::{Error, ErrorKind};
        assert!(!is_peer_disconnect(&anyhow::anyhow!("auth failed")));
        for kind in [
            ErrorKind::TimedOut,
            ErrorKind::UnexpectedEof,
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidData,
        ] {
            assert!(!is_peer_disconnect(&anyhow::Error::new(Error::from(kind))));
        }
    }

    /// The accept-loop deadline must saturate instead of panicking on
    /// unrepresentable offsets (`u64::MAX` seconds = `Duration::MAX`),
    /// and ordinary values must land on their deadline (review F-APP/G).
    /// Mutation caught: restoring the unchecked `now + Duration` panics
    /// the first arm; a zero-length fallback fails the 1-year floor.
    #[test]
    fn deadline_after_now_saturates_for_duration_max() {
        let now = tokio::time::Instant::now();
        let far = deadline_after_now(u64::MAX);
        let ahead = far.saturating_duration_since(now);
        assert!(
            ahead >= Duration::from_secs(365 * 24 * 3600),
            "Duration::MAX must clamp to the far future, got {ahead:?}"
        );
        let soon = deadline_after_now(60);
        let ahead = soon.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            ahead >= Duration::from_secs(59),
            "an ordinary 60 s deadline must stay a deadline, got {ahead:?}"
        );
    }

    fn panic_reporting_logger() -> (Arc<Logger>, mpsc::Receiver<ELog>) {
        let (tx, rx) = mpsc::channel::<ELog>(4);
        let cfg = LogConfig {
            connection_errors: true,
            ..Default::default()
        };
        (Arc::new(Logger::new(tx, cfg)), rx)
    }

    /// A panicked handler must be observable as `Some(Err(e))` with
    /// `is_panic() == true` and produce a visible log line — it used to
    /// vanish because the accept-loop cleanup discarded every result
    /// (review R25).
    #[tokio::test]
    async fn panicking_task_surfaces_as_join_error_and_log_line() {
        let (logger, mut rx) = panic_reporting_logger();

        let mut tasks: JoinSet<()> = JoinSet::new();
        tasks.spawn(async {
            panic!("simulated handler panic");
        });

        // Accept-loop shape: poll without blocking until the task is
        // joinable. Bounded so a regression can't spin forever.
        let mut finished = None;
        for _ in 0..100 {
            match tasks.try_join_next() {
                Some(res) => {
                    finished = Some(res);
                    break;
                }
                None => tokio::task::yield_now().await,
            }
        }
        let res = finished.expect("panicked task must become joinable");
        assert!(res.is_err());
        assert!(
            res.as_ref().unwrap_err().is_panic(),
            "JoinError must be reported as a panic"
        );

        report_finished_task(&logger, res);
        let msg = match rx.recv().await {
            Some(ELog::Error(m)) => m,
            _ => panic!("expected a connection_error for the panicked handler"),
        };
        assert!(
            msg.contains("panicked") && msg.contains("simulated handler panic"),
            "panic report must name the panic, got: {msg}"
        );
    }

    /// Drain-loop shape: `join_next().await` resolves with the panic and
    /// the fixed loop routes it to the logger. Cancellation — the
    /// expected drain-timeout abort outcome — must stay unlogged.
    #[tokio::test]
    async fn drain_loop_reports_panic_but_stays_silent_on_cancellation() {
        let (logger, mut rx) = panic_reporting_logger();

        let mut tasks: JoinSet<()> = JoinSet::new();
        tasks.spawn(async {
            panic!("drain-side panic");
        });
        while let Some(res) = tasks.join_next().await {
            report_finished_task(&logger, res);
        }
        let msg = match rx.recv().await {
            Some(ELog::Error(m)) => m,
            _ => panic!("expected a connection_error for the panicked handler"),
        };
        assert!(msg.contains("drain-side panic"), "got: {msg}");

        // A real cancelled JoinError: abort a sleeping task mid-flight.
        let mut tasks: JoinSet<()> = JoinSet::new();
        let handle = tasks.spawn(async {
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        handle.abort();
        let res = tasks
            .join_next()
            .await
            .expect("aborted task must yield a result");
        assert!(res.as_ref().unwrap_err().is_cancelled());
        report_finished_task(&logger, res);
        assert!(
            rx.try_recv().is_err(),
            "cancellation must not be logged (expected on drain-timeout abort)"
        );
    }
}
