//! Commands that work on the server directory while no server owns it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use resocks5_net::mcp_jack::{NewClient, ServerDir, ServerError};
use serde_json::json;

use super::{enable, CredsAction};
use crate::cli::service::home::settings_dir;
use crate::config::users_file::create_private;
use crate::config::{MainConfig, McpJackConfig};

/// The `mcp_jack:` section of the config in this directory, or the defaults.
/// Reading only: these commands never create config files.
fn settings() -> Result<McpJackConfig> {
    let path = &settings_dir()?.join(crate::config::MAIN_PATH);
    if !path.exists() {
        return Ok(McpJackConfig::default());
    }
    let main: MainConfig =
        ktav::from_file(path).with_context(|| format!("read {}", path.display()))?;
    Ok(main.mcp_jack)
}

pub(super) fn server_dir(dir: Option<PathBuf>) -> Result<ServerDir> {
    let dir = match dir {
        Some(dir) => dir,
        None => settings_dir()?.join(settings()?.dir),
    };
    Ok(ServerDir::new(dir).with_private_writer(create_private))
}

pub(super) fn bundle_dir(dir: &ServerDir, name: &str) -> PathBuf {
    dir.path().join("clients").join(name)
}

/// The SDK error, with what to do while a server holds the directory.
fn explain(error: ServerError) -> anyhow::Error {
    match error {
        ServerError::InUse(why) => anyhow!(
            "{why}: manage it online (`resocks5 mcp-jack admin …`) or stop the server first"
        ),
        other => anyhow!("{other}"),
    }
}

fn default_url(listen: &str) -> String {
    // A wildcard listener is reached from this machine by loopback.
    let listen = listen
        .replace("0.0.0.0:", "127.0.0.1:")
        .replace("[::]:", "[::1]:");
    format!("http://{listen}/mcp-jack")
}

/// The client to create in `out`, for the server this config describes.
fn client(name: &str, admin: bool, out: &Path, url: Option<&str>) -> Result<NewClient> {
    let settings = settings()?;
    let url = url.map_or_else(|| default_url(&settings.listen), str::to_owned);
    let mut client = NewClient::new(name, out, url, settings.audience.clone());
    client.admin = admin;
    client.encryption = settings.encryption()?;
    Ok(client)
}

/// Creates the server key, the registry and the administrator's client config.
fn create(dir: &ServerDir, url: Option<&str>) -> Result<PathBuf> {
    let admin = client("admin", true, &bundle_dir(dir, "admin"), url)?;
    dir.init_admin(&admin).map_err(explain)
}

pub(super) fn init(dir: &ServerDir, url: Option<&str>) -> Result<()> {
    let config = create(dir, url)?;
    let (public_key, kid) = dir.server_public_key().map_err(explain)?;
    println!("Server key: {public_key} (kid {kid})");
    println!("Administrator client config: {}", config.display());
    println!();
    println!("Next:");
    println!(
        "  1. set mcp_jack.enabled: true in {}",
        crate::config::MAIN_PATH
    );
    println!("  2. resocks5 start");
    println!("  3. resocks5 mcp-jack status");
    Ok(())
}

fn warn_no_admin(admins: usize) {
    if admins == 0 {
        println!(
            "warning: no administrator key is left; `resocks5 mcp-jack creds add <name> --admin` \
             or `invite` gives access again"
        );
    }
}

pub(super) fn creds(dir: &ServerDir, action: CredsAction) -> Result<()> {
    match action {
        CredsAction::List => {
            println!("{:<24} {:<8} KID", "NAME", "ROLE");
            for key in dir.keys().map_err(explain)? {
                let role = if key.admin { "admin" } else { "reader" };
                println!("{:<24} {:<8} {}", key.name, role, key.kid);
            }
        }
        CredsAction::Add {
            name,
            admin,
            out,
            url,
        } => {
            let out = out.unwrap_or_else(|| bundle_dir(dir, &name));
            let client = client(&name, admin, &out, url.as_deref())?;
            let config = dir.create_client(&client).map_err(explain)?;
            println!("Added key '{name}'. Client config: {}", config.display());
            println!("It holds the private key: hand the directory over a private channel.");
        }
        CredsAction::Import {
            name,
            public_key,
            admin,
            url,
            enable,
        } => {
            let change = enable
                .then(|| enable::prepare(&settings_dir()?, url.as_deref()))
                .transpose()?;
            let settings = match &change {
                Some(change) => change.settings.clone(),
                None => settings()?,
            };
            if enable && !dir.is_initialized() {
                create(dir, Some(&default_url(&settings.listen)))?;
            }
            let encryption = settings.encryption()?;
            let (server_public_key, server_kid) = dir.server_public_key().map_err(explain)?;
            dir.add_key(&name, &public_key, admin).map_err(explain)?;
            let kid = dir
                .keys()
                .map_err(explain)?
                .into_iter()
                .find(|key| key.name == name)
                .map(|key| key.kid);
            // The members netivri and tor-socks5 answer, so one client reads all.
            let answer = json!({
                "user": { "name": name, "kid": kid, "public_key": public_key, "admin": admin },
                "url": url.unwrap_or_else(|| default_url(&settings.listen)),
                "encryption": encryption.as_str(),
                "server_public_key": server_public_key,
                "server_kid": server_kid,
                "audience": settings.audience,
            });
            // Last: a refused key leaves the config as it was.
            if let Some(change) = change {
                change.write()?;
                eprintln!(
                    "Management is on at {}. Restart the server.",
                    settings.listen
                );
            }
            println!("{answer}");
        }
        CredsAction::SetAdmin { name, admin } => {
            let left = dir.set_admin(&name, admin).map_err(explain)?;
            let role = if admin {
                "an administrator"
            } else {
                "a reader"
            };
            println!("Key '{name}' is now {role}.");
            warn_no_admin(left);
        }
        CredsAction::Revoke { name } => {
            let left = dir.revoke(&name).map_err(explain)?;
            println!("Revoked key '{name}'.");
            warn_no_admin(left);
        }
    }
    Ok(())
}

pub(super) fn invite(dir: &ServerDir, out: &Path, ttl_seconds: u64) -> Result<()> {
    // Checked first, so a code is never registered without a file for it.
    if out.exists() {
        bail!("{} exists already", out.display());
    }
    let code = dir
        .invite(Duration::from_secs(ttl_seconds))
        .map_err(explain)?;
    create_private(out, code.as_bytes()).with_context(|| format!("create {}", out.display()))?;
    let (public_key, kid) = dir.server_public_key().map_err(explain)?;
    println!(
        "Invite code written to {} (valid {ttl_seconds} s).",
        out.display()
    );
    println!("Server key: {public_key} (kid {kid})");
    Ok(())
}
