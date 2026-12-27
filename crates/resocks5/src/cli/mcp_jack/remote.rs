//! Online commands: signed calls to a running server.

use std::io::{IsTerminal, Write};
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use mcp_jack::commands::Group;
use resocks5_net::mcp_jack::ManagementClient;
use serde_json::{json, Value};

use super::{AccountAction, ConfigAction, McpJackAction, UpstreamAction};

/// `resocks5 mcp-jack admin …`: the management commands of the protocol.
pub(super) fn admin(mut args: Vec<String>) -> Result<()> {
    if args.is_empty() {
        args.push("help".to_owned());
    }
    // The commands take absolute paths only.
    let mut path_next = false;
    for arg in &mut args {
        if path_next {
            if let Ok(absolute) = std::path::absolute(arg.as_str()) {
                *arg = absolute.to_string_lossy().into_owned();
            }
        }
        path_next = matches!(
            arg.as_str(),
            "--config" | "--secret" | "--public" | "--invite-file" | "--new-key-file"
        );
    }
    let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
    let status = mcp_jack::commands::run_for(
        &[Group::Client, Group::Admin],
        &args,
        "resocks5 mcp-jack admin",
        &mut out,
        &mut err,
    );
    if status != 0 {
        out.flush()?;
        std::process::exit(status.into());
    }
    Ok(())
}

pub(super) fn connect(path: &Path) -> Result<ManagementClient> {
    ManagementClient::open(path)
        .map_err(|e| anyhow!("{e}\nrun `resocks5 mcp-jack init` or `creds add`, or give --client"))
}

fn print_json(value: &Value) -> Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{value:#}")?;
    Ok(())
}

fn password() -> Result<String> {
    if !std::io::stdin().is_terminal() {
        return rpassword::read_password().context("read password from stdin");
    }
    let first = rpassword::prompt_password("Password: ")?;
    if first != rpassword::prompt_password("Confirm password: ")? {
        bail!("passwords did not match");
    }
    Ok(first)
}

/// A value of `config set`: JSON when it parses as JSON, else a string.
pub(super) fn setting_value(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned()))
}

fn upstream(action: UpstreamAction) -> (&'static str, Value) {
    match action {
        UpstreamAction::List => ("upstream.list", json!({})),
        UpstreamAction::Add { list, entry } => {
            ("upstream.add", json!({ "list": list, "entry": entry }))
        }
        UpstreamAction::Remove {
            list,
            host,
            port,
            user,
        } => (
            "upstream.remove",
            json!({ "list": list, "host": host, "port": port, "user": user }),
        ),
        UpstreamAction::Quarantine { host, port } => {
            ("upstream.quarantine", json!({ "host": host, "port": port }))
        }
        UpstreamAction::Release { host, port } => {
            ("upstream.release", json!({ "host": host, "port": port }))
        }
    }
}

fn account(action: AccountAction) -> Result<(&'static str, Value)> {
    Ok(match action {
        AccountAction::List => ("account.list", json!({})),
        AccountAction::Add { name } => (
            "account.add",
            json!({ "name": name, "password": password()? }),
        ),
        AccountAction::AddInit { name } => ("account.add", json!({ "name": name })),
        AccountAction::SetPassword { name } => (
            "account.set_password",
            json!({ "name": name, "password": password()? }),
        ),
        AccountAction::Update {
            name,
            enabled,
            direct,
            allowed_clients,
        } => {
            let mut args = json!({ "name": name });
            if let Some(enabled) = enabled {
                args["enabled"] = json!(enabled);
            }
            if let Some(direct) = direct {
                args["direct"] = json!(direct);
            }
            if let Some(rule) = allowed_clients {
                args["allowed_clients"] = if rule.is_empty() {
                    Value::Null
                } else {
                    json!(rule)
                };
            }
            ("account.update", args)
        }
        AccountAction::Remove { name } => ("account.remove", json!({ "name": name })),
    })
}

/// The tool and arguments of an online command.
fn request(action: McpJackAction) -> Result<(String, Value)> {
    let fixed = |tool: &str, args: Value| Ok((tool.to_owned(), args));
    match action {
        McpJackAction::Call {
            tool,
            args,
            args_file,
        } => {
            let text = match (args, args_file) {
                (Some(text), _) => text,
                (None, Some(path)) => std::fs::read_to_string(&path)
                    .with_context(|| format!("read {}", path.display()))?,
                (None, None) => "{}".to_owned(),
            };
            let args: Value = serde_json::from_str(&text).context("the arguments are not JSON")?;
            Ok((tool, args))
        }
        McpJackAction::Status => fixed("server.status", json!({})),
        McpJackAction::Reload => fixed("server.reload", json!({})),
        McpJackAction::Restart {
            drop_connections,
            allow_lockout,
        } => fixed(
            "server.restart",
            json!({ "drop_connections": drop_connections, "allow_lockout": allow_lockout }),
        ),
        McpJackAction::Shutdown => fixed("server.shutdown", json!({})),
        McpJackAction::Logs { lines } => fixed("server.logs", json!({ "lines": lines })),
        McpJackAction::Upstream { action } => {
            let (tool, args) = upstream(action);
            fixed(tool, args)
        }
        McpJackAction::Account { action } => {
            let (tool, args) = account(action)?;
            fixed(tool, args)
        }
        McpJackAction::Config { action } => match action {
            ConfigAction::Get => fixed("config.get", json!({})),
            ConfigAction::Set {
                setting,
                value,
                no_apply,
            } => fixed(
                "config.set",
                json!({ "setting": setting, "value": setting_value(&value), "apply": !no_apply }),
            ),
            ConfigAction::Read { file } => fixed("config.read", json!({ "file": file })),
            ConfigAction::Write {
                file,
                path,
                no_apply,
            } => {
                let text = std::fs::read_to_string(&path)
                    .with_context(|| format!("read {}", path.display()))?;
                fixed(
                    "config.write",
                    json!({ "file": file, "text": text, "apply": !no_apply }),
                )
            }
        },
        McpJackAction::Init { .. }
        | McpJackAction::Creds { .. }
        | McpJackAction::Invite { .. }
        | McpJackAction::Admin { .. }
        | McpJackAction::Tools => bail!("not a tool call"),
    }
}

pub(super) fn run(client_file: &Path, action: McpJackAction) -> Result<()> {
    if matches!(action, McpJackAction::Tools) {
        let client = connect(client_file)?;
        let listing = client.tools().map_err(|e| anyhow!("{e}"))?;
        return print_json(&listing);
    }
    let raw_text = matches!(
        action,
        McpJackAction::Config {
            action: ConfigAction::Read { .. }
        }
    );
    let (tool, args) = request(action)?;
    let client = connect(client_file)?;
    let answer = client
        .call(&tool, &args)
        .map_err(|e| anyhow!("{tool}: {e}"))?;
    match answer.get("text").and_then(Value::as_str) {
        // The file itself, so that it can be redirected and written back.
        Some(text) if raw_text => {
            print!("{text}");
            Ok(())
        }
        _ => print_json(&answer),
    }
}
