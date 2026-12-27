//! The tools of this program. The lifecycle and upstream health tools come
//! from the SDK.

use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;

use anyhow::{bail, Result};
use serde_json::{json, Value};

use super::accounts::{self, Update};
use super::edit::{self, ConfigFile};
use super::Manager;
use resocks5_net::mcp_jack::{
    object_schema, optional_bool, optional_str, optional_u64, required_str, Arg, Tool, ToolError,
    ToolSet,
};

/// Bytes of the log file read at most for `server.logs`.
const LOG_TAIL_BYTES: u64 = 256 * 1024;

pub(super) fn failed(error: impl std::fmt::Display) -> ToolError {
    ToolError::Failed(format!("{error:#}"))
}

const APPLY: Arg = (
    "apply",
    "boolean",
    "Put the change into use at once (default true)",
    false,
);
const NAME: Arg = ("name", "string", "Account name", true);
const LIST: Arg = (
    "list",
    "string",
    "socks5_v4, socks5_v6, http_v4, http_v6, https_v4 or https_v6",
    true,
);

/// An admin tool over the manager.
fn tool(
    manager: &Arc<Manager>,
    name: &str,
    description: &str,
    args: &[Arg],
    run: impl Fn(&Manager, &Value) -> Result<Value, ToolError> + Send + Sync + 'static,
) -> Tool {
    let manager = Arc::clone(manager);
    Tool::new(name, description, move |_, arguments| {
        run(&manager, arguments)
    })
    .input(object_schema(args))
}

/// A tool that changes a config file and then applies it.
fn change(
    manager: &Arc<Manager>,
    name: &str,
    description: &str,
    args: &[Arg],
    run: impl Fn(&Value) -> Result<Value, ToolError> + Send + Sync + 'static,
) -> Tool {
    let mut all = args.to_vec();
    all.push(APPLY);
    tool(
        manager,
        name,
        description,
        &all,
        move |manager, arguments| {
            let apply = optional_bool(arguments, "apply")?.unwrap_or(true);
            let _changes = manager.serialize_changes();
            let mut done = run(arguments)?;
            let applied = if apply {
                manager
                    .apply()
                    .map_err(|e| failed(format!("the change is written but not applied: {e:#}")))?
            } else {
                json!({ "applied": false })
            };
            if let (Some(done), Some(applied)) = (done.as_object_mut(), applied.as_object()) {
                done.extend(applied.clone());
            }
            Ok(done)
        },
    )
}

pub(super) fn tool_set(manager: &Arc<Manager>) -> ToolSet {
    server_tools(manager)
        .merge(config_tools(manager))
        .merge(account_tools(manager))
}

fn server_tools(manager: &Arc<Manager>) -> ToolSet {
    ToolSet::new().with(tool(
        manager,
        "server.logs",
        "Last lines of the log file (needs file_log.enabled).",
        &[(
            "lines",
            "integer",
            "How many lines, 1..1000 (default 100)",
            false,
        )],
        |manager, args| {
            let lines = optional_u64(args, "lines")?.unwrap_or(100).clamp(1, 1000);
            let lines = usize::try_from(lines).unwrap_or(1000);
            log_tail(manager, lines).map_err(failed)
        },
    ))
}

/// What `server.status` answers.
pub(super) fn status(manager: &Manager) -> Value {
    let parts = &manager.parts;
    let limits = &parts.limits;
    let routes = parts.live.load();
    let groups: Vec<Value> = routes
        .groups()
        .iter()
        .map(|(name, rotator)| {
            let dead = rotator
                .all_proxies()
                .iter()
                .filter(|proxy| rotator.is_quarantined(proxy))
                .count();
            json!({ "group": name, "upstreams": rotator.len(), "quarantined": dead })
        })
        .collect();
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "pid": std::process::id(),
        "uptime_sec": limits.started.elapsed().as_secs(),
        "listen": format!("{}:{}", parts.main.listen_host, parts.main.port),
        "clients": {
            "active": limits.max_clients.saturating_sub(limits.clients.available_permits()),
            "max": limits.max_clients,
        },
        "direct": {
            "active": limits.max_direct.saturating_sub(limits.direct.available_permits()),
            "max": limits.max_direct,
        },
        "accounts": routes.auth.users_count(),
        "groups": groups,
    })
}

fn log_tail(manager: &Manager, lines: usize) -> Result<Value> {
    let log = &manager.parts.main.file_log;
    if !log.enabled {
        bail!("file_log is off, so there is no log file to read");
    }
    let mut file = std::fs::File::open(&log.path)?;
    let start = file.metadata()?.len().saturating_sub(LOG_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(LOG_TAIL_BYTES).read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut tail: Vec<&str> = text.lines().rev().take(lines).collect();
    tail.reverse();
    Ok(json!({ "lines": tail }))
}

fn config_tools(manager: &Arc<Manager>) -> ToolSet {
    ToolSet::new()
        .with(tool(
            manager,
            "config.get",
            "The main config on disk as JSON.",
            &[],
            |_, _| {
                let configs = crate::config::load_or_init().map_err(failed)?;
                serde_json::to_value(&configs.main).map_err(failed)
            },
        ))
        .with(
            change(
                manager,
                "config.set",
                "Set one setting of the main config, comments kept. A null value \
             removes it, which restores the default.",
                &[],
                |args| {
                    let setting = required_str(args, "setting")?;
                    let value = args.get("value").ok_or_else(|| {
                        ToolError::InvalidArguments("`value` is required".to_owned())
                    })?;
                    edit::set_setting(setting, value).map_err(failed)?;
                    Ok(json!({ "setting": setting }))
                },
            )
            // `value` takes any JSON type, so this schema is written out.
            .input(json!({
                "type": "object",
                "properties": {
                    "setting": {
                        "type": "string",
                        "description": "Dotted name, such as network.connect_timeout_sec",
                    },
                    "value": { "description": "New value; null restores the default" },
                    "apply": { "type": "boolean", "description": APPLY.2 },
                },
                "required": ["setting", "value"],
                "additionalProperties": false,
            })),
        )
        .with(tool(
            manager,
            "config.read",
            "The text of a config file. The proxy list holds upstream passwords.",
            &[("file", "string", "main or proxy_list", true)],
            |_, args| {
                let file = ConfigFile::from_name(required_str(args, "file")?).map_err(failed)?;
                Ok(json!({ "text": file.read().map_err(failed)? }))
            },
        ))
        .with(change(
            manager,
            "config.write",
            "Replace a config file. It is checked first; a file a server could not \
             start with is refused.",
            &[
                ("file", "string", "main or proxy_list", true),
                ("text", "string", "The whole new file", true),
            ],
            |args| {
                let file = ConfigFile::from_name(required_str(args, "file")?).map_err(failed)?;
                file.write(required_str(args, "text")?).map_err(failed)?;
                Ok(json!({ "written": true }))
            },
        ))
        .with(change(
            manager,
            "upstream.add",
            "Add an upstream to a list of the proxy list file.",
            &[
                LIST,
                (
                    "entry",
                    "string",
                    "[*]user:password@host:port[;secure_only], a leading * makes a gate",
                    true,
                ),
            ],
            |args| {
                edit::add_upstream(required_str(args, "list")?, required_str(args, "entry")?)
                    .map_err(failed)?;
                Ok(json!({ "added": 1 }))
            },
        ))
        .with(change(
            manager,
            "upstream.remove",
            "Remove an upstream from a list of the proxy list file.",
            &[
                LIST,
                ("host", "string", "Upstream host", true),
                ("port", "integer", "Upstream port", true),
                ("user", "string", "Only the entry of this user", false),
            ],
            |args| {
                let port = optional_u64(args, "port")?
                    .and_then(|port| u16::try_from(port).ok())
                    .ok_or_else(|| {
                        ToolError::InvalidArguments("`port` must be 1..65535".to_owned())
                    })?;
                let removed = edit::remove_upstream(
                    required_str(args, "list")?,
                    required_str(args, "host")?,
                    port,
                    optional_str(args, "user")?,
                )
                .map_err(failed)?;
                Ok(json!({ "removed": removed }))
            },
        ))
}

fn account_tools(manager: &Arc<Manager>) -> ToolSet {
    ToolSet::new()
        .with(tool(
            manager,
            "account.list",
            "Proxy accounts, without hashes.",
            &[],
            |_, _| accounts::list().map_err(failed),
        ))
        .with(change(
            manager,
            "account.add",
            "Add a proxy account. Without a password the first client to log in \
             under the name sets it.",
            &[NAME, ("password", "string", "1..255 bytes", false)],
            |args| {
                let name = required_str(args, "name")?;
                accounts::add(name, optional_str(args, "password")?).map_err(failed)?;
                Ok(json!({ "added": name }))
            },
        ))
        .with(change(
            manager,
            "account.set_password",
            "Change the password of a proxy account.",
            &[NAME, ("password", "string", "1..255 bytes", true)],
            |args| {
                let name = required_str(args, "name")?;
                accounts::set_password(name, required_str(args, "password")?).map_err(failed)?;
                Ok(json!({ "updated": name }))
            },
        ))
        .with(change(
            manager,
            "account.update",
            "Enable, disable, make direct or restrict a proxy account. Open tunnels \
             stay; server.restart with drop_connections cuts them.",
            &[
                NAME,
                (
                    "enabled",
                    "boolean",
                    "Whether the account may log in",
                    false,
                ),
                (
                    "direct",
                    "boolean",
                    "Connect from this server instead of upstreams",
                    false,
                ),
                (
                    "allowed_clients",
                    "string",
                    "IP rules of the account; null removes them",
                    false,
                ),
            ],
            |args| {
                let name = required_str(args, "name")?;
                let allowed_clients = match args.get("allowed_clients") {
                    None => None,
                    Some(Value::Null) => Some(None),
                    Some(_) => Some(optional_str(args, "allowed_clients")?),
                };
                accounts::update(
                    name,
                    &Update {
                        enabled: optional_bool(args, "enabled")?,
                        direct: optional_bool(args, "direct")?,
                        allowed_clients,
                    },
                )
                .map_err(failed)?;
                Ok(json!({ "updated": name }))
            },
        ))
        .with(change(
            manager,
            "account.remove",
            "Remove a proxy account.",
            &[NAME],
            |args| {
                let name = required_str(args, "name")?;
                accounts::remove(name).map_err(failed)?;
                Ok(json!({ "removed": name }))
            },
        ))
}
