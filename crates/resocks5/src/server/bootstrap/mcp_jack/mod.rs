//! Online management of the running server over mcp-jack (not MCP): the
//! listener of `mcp_jack:` in the main config and the state its tools act on.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use tokio::runtime::Handle;
use tokio::sync::oneshot;

use super::startup::HealthKeeper;
use crate::config::{MainConfig, McpJackConfig};
use crate::logger::Logger;
use crate::server::connect::routes::{Control, Limits, Live, Routes, ServerExit};
use resocks5_net::mcp_jack::{
    lifecycle_tools, optional_bool, upstream_tools, Arg, Deferred, Lifecycle, ManagementServer,
    ServerDir, ServerOptions, ToolError, UpstreamSource,
};
use resocks5_net::pool::ProxyPool;
use resocks5_net::rotator::ProxyRotator;
use resocks5_net::types::ProxyConfig;

mod accounts;
mod edit;
mod tools;

pub(crate) use edit::set_value;

#[cfg(test)]
mod tests;

/// What the management tools need from the server run.
pub(crate) struct Parts {
    pub(crate) main: MainConfig,
    pub(crate) live: Arc<Live>,
    pub(crate) pool: Arc<ProxyPool>,
    pub(crate) limits: Arc<Limits>,
    pub(crate) control: Arc<Control>,
    pub(crate) health: Arc<tokio::sync::Mutex<HealthKeeper>>,
    pub(crate) logger: Arc<Logger>,
}

struct Manager {
    parts: Parts,
    runtime: Handle,
    /// One change at a time: every edit is read, checked, written, applied.
    changes: Mutex<()>,
}

/// The running management listener.
pub(crate) struct Management {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    pub(crate) address: std::net::SocketAddr,
}

/// Can a server start with this management section?
pub(crate) fn check_config(config: &McpJackConfig) -> Result<()> {
    if !config.enabled {
        return Ok(());
    }
    config.encryption()?;
    if config.max_connections == 0 {
        bail!("mcp_jack.max_connections must be at least 1");
    }
    if !ServerDir::new(Path::new(&config.dir)).is_initialized() {
        bail!("mcp_jack.dir {} is not initialized", config.dir);
    }
    Ok(())
}

impl Management {
    /// Closes the listener; a restart can bind it again afterwards.
    pub(crate) async fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

/// Starts the listener when `mcp_jack.enabled`.
pub(crate) async fn start(parts: Parts) -> Result<Option<Management>> {
    let config = parts.main.mcp_jack.clone();
    if !config.enabled {
        return Ok(None);
    }
    let dir = ServerDir::new(&config.dir);
    if !dir.is_initialized() {
        bail!(
            "mcp_jack is enabled but {} is not initialized: run `resocks5 mcp-jack init`",
            dir.path().display()
        );
    }
    let encryption = config.encryption()?;
    let mut options = ServerOptions::new(config.audience.clone());
    options.encryption = encryption;
    options.max_connections = config.max_connections;
    options.server_name = "resocks5".to_owned();
    options.server_version = env!("CARGO_PKG_VERSION").to_owned();

    let logger = parts.logger.clone();
    let manager = Arc::new(Manager {
        parts,
        runtime: Handle::current(),
        changes: Mutex::new(()),
    });
    let tools = upstream_tools(manager.clone())
        .merge(lifecycle_tools(manager.clone()))
        .merge(tools::tool_set(&manager));
    let server = ManagementServer::bind(&config.listen, &dir, options, tools)
        .await
        .map_err(|e| anyhow!("mcp_jack: {e}"))?;
    let address = server.local_addr().context("mcp_jack listener address")?;
    let plain = config.encryption != "required" && !address.ip().is_loopback();
    logger.lifecycle(move || {
        format!(
            "mcp-jack management on {address} (encryption {})",
            config.encryption
        )
    });
    if plain {
        logger.lifecycle(|| {
            "warning: mcp-jack management is reachable off this host without required \
             encryption: put TLS in front or set mcp_jack.encryption: required"
                .to_string()
        });
    }
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    Ok(Some(Management {
        stop,
        task,
        address,
    }))
}

impl UpstreamSource for Manager {
    fn groups(&self) -> Vec<(String, Arc<ProxyRotator>)> {
        self.parts.live.load().groups()
    }
}

/// Settings that a reload cannot apply to the running process.
fn restart_required(running: &MainConfig, next: &MainConfig) -> Vec<&'static str> {
    fn differs<T: serde::Serialize>(a: &T, b: &T) -> bool {
        ktav::to_string(a).ok() != ktav::to_string(b).ok()
    }
    let (a, b) = (&running.network, &next.network);
    [
        ("port", running.port != next.port),
        ("listen_host", running.listen_host != next.listen_host),
        ("log", differs(&running.log, &next.log)),
        ("file_log", differs(&running.file_log, &next.file_log)),
        ("pool", differs(&running.pool, &next.pool)),
        ("mcp_jack", differs(&running.mcp_jack, &next.mcp_jack)),
        (
            "network.max_concurrent_clients",
            a.max_concurrent_clients != b.max_concurrent_clients,
        ),
        (
            "network.max_concurrent_direct",
            a.max_concurrent_direct != b.max_concurrent_direct,
        ),
        (
            "network.max_per_upstream",
            a.max_per_upstream != b.max_per_upstream,
        ),
    ]
    .into_iter()
    .filter_map(|(name, changed)| changed.then_some(name))
    .collect()
}

impl Manager {
    fn serialize_changes(&self) -> std::sync::MutexGuard<'_, ()> {
        self.changes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the config files again and puts them into use. The caller holds
    /// the changes guard. On an error the running settings stay.
    fn apply(&self) -> Result<Value> {
        let configs = crate::config::load_or_init()?;
        let routes = Routes::build(&configs)?;
        let parts = &self.parts;
        let old = parts.live.load();

        // Health follows each upstream into its new rotator.
        let old_groups = old.groups();
        for (name, rotator) in routes.groups() {
            if let Some((_, previous)) = old_groups.iter().find(|(n, _)| *n == name) {
                rotator.restore_health(&previous.health());
            }
        }
        let mut health = self.runtime.block_on(parts.health.lock());
        self.runtime.block_on(health.finish());
        let old = parts.live.swap(routes);
        let current = parts.live.load();
        health.start(&configs.main, &current, &parts.pool, &parts.logger);
        drop(health);
        self.repool(&old, &current);

        let restart = restart_required(&parts.main, &configs.main);
        let groups: Vec<Value> = current
            .groups()
            .iter()
            .map(|(name, rotator)| json!({ "group": name, "upstreams": rotator.len() }))
            .collect();
        parts
            .logger
            .lifecycle(|| "Configuration reloaded on a management request.".to_string());
        Ok(json!({
            "applied": true,
            "restart_required": restart,
            "groups": groups,
            "accounts": current.auth.users_count(),
        }))
    }

    /// Spare connections follow the upstream lists. The pool keys its spares
    /// by `(host, port)`, so an address whose entries changed starts over.
    fn repool(&self, old: &Routes, new: &Routes) {
        let pool = &self.parts.pool;
        if !pool.enabled() {
            return;
        }
        let proxies = |routes: &Routes| -> Vec<Arc<ProxyConfig>> {
            routes
                .direct_rotators()
                .iter()
                .flat_map(|r| r.all_proxies().to_vec())
                .collect()
        };
        let same = |a: &ProxyConfig, b: &ProxyConfig| {
            a.host == b.host && a.port == b.port && a.user == b.user && a.password == b.password
        };
        let (before, after) = (proxies(old), proxies(new));
        for gone in before.iter().filter(|p| !after.iter().any(|q| same(p, q))) {
            pool.forget(gone);
        }
        let _runtime = self.runtime.enter();
        for proxy in after {
            // A no-op for an address that already has its refill task.
            pool.spawn_refill_for(proxy);
        }
    }

    /// Checks that the configs on disk can start a server.
    fn check_restart(&self, allow_lockout: bool) -> Result<bool> {
        let configs = crate::config::load_or_init()?;
        Routes::build(&configs)?;
        let running = &self.parts.main;
        let next = &configs.main;
        if next.port != running.port {
            check_bindable(&format!("{}:{}", next.listen_host, next.port))?;
        }
        check_management(&running.mcp_jack, &next.mcp_jack, allow_lockout)?;
        Ok(next.mcp_jack.enabled)
    }

    /// Asks the accept loop to end.
    fn exit_later(&self, answer: Value, exit: ServerExit) -> Deferred {
        let control = self.parts.control.clone();
        Deferred::new(answer, move || control.request(exit))
    }
}

impl Lifecycle for Manager {
    fn status(&self) -> Result<Value, ToolError> {
        Ok(tools::status(self))
    }

    fn reload(&self) -> Result<Value, ToolError> {
        let _changes = self.serialize_changes();
        self.apply().map_err(tools::failed)
    }

    fn restart_arguments(&self) -> &'static [Arg] {
        &[
            (
                "drop_connections",
                "boolean",
                "Cut every open tunnel (default false)",
                false,
            ),
            (
                "allow_lockout",
                "boolean",
                "Restart even if the new config turns mcp_jack off",
                false,
            ),
        ]
    }

    fn restart(&self, arguments: &Value) -> Result<Deferred, ToolError> {
        let drop_connections = optional_bool(arguments, "drop_connections")?.unwrap_or(false);
        let allow_lockout = optional_bool(arguments, "allow_lockout")?.unwrap_or(false);
        let _changes = self.serialize_changes();
        let managed = self.check_restart(allow_lockout).map_err(tools::failed)?;
        Ok(self.exit_later(
            json!({ "restarting": true, "management_after_restart": managed }),
            ServerExit::Restart { drop_connections },
        ))
    }

    fn shutdown(&self) -> Result<Deferred, ToolError> {
        Ok(self.exit_later(
            json!({ "stopping": true }),
            ServerExit::Stop {
                drop_connections: false,
            },
        ))
    }
}

fn port_of(address: &str) -> Option<&str> {
    address.rsplit_once(':').map(|(_, port)| port)
}

fn check_bindable(address: &str) -> Result<()> {
    std::net::TcpListener::bind(address)
        .map(drop)
        .with_context(|| format!("the new address {address} cannot be bound; not restarting"))
}

/// A restart must not cut off the only way to manage the server by accident.
fn check_management(
    running: &McpJackConfig,
    next: &McpJackConfig,
    allow_lockout: bool,
) -> Result<()> {
    if !next.enabled {
        if !allow_lockout {
            bail!(
                "the new config disables mcp_jack, so the server could not be managed \
                 online any more; pass allow_lockout: true if that is meant"
            );
        }
        return Ok(());
    }
    check_config(next)?;
    // The running listener holds its own port until the restart, so only
    // another port can be tried now.
    if port_of(&next.listen) != port_of(&running.listen) {
        check_bindable(&next.listen)?;
    }
    Ok(())
}
