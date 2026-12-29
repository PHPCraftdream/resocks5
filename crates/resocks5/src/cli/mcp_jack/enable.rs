//! Turning the management on from the command line, so that nobody has to edit
//! the config for it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};

use crate::config::users_file::{write_atomic_text, UsersFileLock};
use crate::config::{load_or_init_main_at, MainConfig, McpJackConfig, MAIN_PATH};
use crate::server::bootstrap::set_value;

const HTTP_PORT: u16 = 80;

/// A checked change of the main config that is not written yet.
pub(super) struct Change {
    path: PathBuf,
    /// Nothing when the management is on already.
    text: Option<String>,
    pub(super) settings: McpJackConfig,
    _lock: UsersFileLock,
}

/// The change that turns the management on for clients that use `url`. A
/// management that is on keeps its address: its owner chose it.
pub(super) fn prepare(home: &Path, url: Option<&str>) -> Result<Change> {
    load_or_init_main_at(home)?;
    let path = home.join(MAIN_PATH);
    let lock = UsersFileLock::acquire(&path)?;
    let source =
        std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let parse = |text: &str| {
        ktav::from_str::<MainConfig>(text)
            .map(|main| main.mcp_jack)
            .map_err(|e| anyhow!("{} does not parse: {e}", path.display()))
    };
    let current = parse(&source)?;
    if current.enabled {
        return Ok(Change {
            path,
            text: None,
            settings: current,
            _lock: lock,
        });
    }
    let mut text = set_value(&source, "mcp_jack.enabled", &json!(true))?;
    let mut set = |name: &str, value: Value| -> Result<()> {
        text = set_value(&text, &format!("mcp_jack.{name}"), &value)?;
        Ok(())
    };
    if current.encryption != "required" {
        set("encryption", json!("required"))?;
    }
    if let Some(listen) = url.map(listen_for).transpose()?.flatten() {
        set("listen", json!(listen))?;
    }
    let settings = parse(&text)?;
    Ok(Change {
        path,
        text: Some(text),
        settings,
        _lock: lock,
    })
}

impl Change {
    pub(super) fn write(self) -> Result<()> {
        match &self.text {
            Some(text) => write_atomic_text(&self.path, text)
                .with_context(|| format!("write {}", self.path.display())),
            None => Ok(()),
        }
    }
}

/// Where to listen for clients of `url`. Nothing for an onion service or a TLS
/// proxy: those run beside the server and lead to the configured address.
pub(super) fn listen_for(url: &str) -> Result<Option<String>> {
    let bad = || anyhow!("--url must look like http://host:port/mcp-jack");
    if url.starts_with("https://") {
        return Ok(None);
    }
    let authority = url.strip_prefix("http://").ok_or_else(bad)?;
    let authority = authority.split('/').next().unwrap_or_default();
    // An IPv6 address without a port has colons of its own.
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, port.parse().map_err(|_| bad())?),
        _ => (authority, HTTP_PORT),
    };
    if host.is_empty() || host.contains(['@', '?', '#']) || port == 0 {
        bail!(bad());
    }
    if host.to_ascii_lowercase().ends_with(".onion") {
        return Ok(None);
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let ip = match bare.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => ip,
        Ok(IpAddr::V6(_)) => Ipv6Addr::UNSPECIFIED.into(),
        _ if host.eq_ignore_ascii_case("localhost") => Ipv4Addr::LOCALHOST.into(),
        // The public address may belong to a router in front of this machine.
        _ => Ipv4Addr::UNSPECIFIED.into(),
    };
    Ok(Some(SocketAddr::new(ip, port).to_string()))
}
