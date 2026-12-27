use serde::{Deserialize, Serialize};

use crate::config::{
    AuthConfig, FileLogConfig, NetworkConfig, TlsFragmentConfig, UpstreamAuthConfig,
};
use crate::logger::LogConfig;
use resocks5_net::pool::PoolConfig;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct MainConfig {
    pub port: u16,
    /// Host (interface) the listener binds on. Defaults to `127.0.0.1`
    /// so a fresh install never accidentally exposes the proxy to the
    /// network — flip to `0.0.0.0` (LAN) or `::` (IPv6 dual-stack) only
    /// when you know the auth and banned_patterns are right for that.
    #[serde(default = "default_listen_host")]
    pub listen_host: String,
    #[serde(default)]
    pub banned_patterns: Vec<String>,
    pub auth: AuthConfig,
    /// Outbound (upstream) authentication policy — see `UpstreamAuthConfig`.
    /// Optional section; defaults to clear-text fallback
    /// (`secure_only: false`) so existing proxy lists behave as before.
    #[serde(default)]
    pub upstream_auth: UpstreamAuthConfig,
    /// Per-event-type log flags. Defaults via `LogConfig::default()`
    /// when the section is missing — `serde(default)` here covers the
    /// field, each flag inside has its own per-field default.
    #[serde(default)]
    pub log: LogConfig,
    /// Pre-connect TCP pool toward upstream proxies. See `pool.rs`.
    /// `enabled: false` by default, so old configs are unaffected.
    #[serde(default)]
    pub pool: PoolConfig,
    /// TLS ClientHello fragmentation for outgoing upstream connections.
    /// `enabled: false` by default, so existing configs are unaffected.
    #[serde(default)]
    pub tls_fragment: TlsFragmentConfig,
    /// Connect/handshake/tunnel timeouts and TCP keepalive — the
    /// safety net that prevents dead upstreams from leaking sockets
    /// and tasks indefinitely.
    #[serde(default)]
    pub network: NetworkConfig,
    /// Optional file destination for the log channel.
    /// `enabled: false` by default, so existing configs are unaffected.
    #[serde(default)]
    pub file_log: FileLogConfig,
    /// Global client admission rule (comma-separated IP/CIDR list,
    /// `"*"` = any). See `config::allowed_clients`. The effective rule is
    /// global ∩ per-user; a missing per-user rule (`None`) does NOT
    /// widen the global one.
    #[serde(
        default = "default_allowed_clients",
        deserialize_with = "allowed_clients_value"
    )]
    pub allowed_clients: String,
    /// Online management over mcp-jack; off by default.
    #[serde(default)]
    pub mcp_jack: McpJackConfig,
}

/// The `mcp_jack:` section: the management listener of the running server.
/// mcp-jack is not MCP: only its signed clients can talk to it.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct McpJackConfig {
    pub enabled: bool,
    /// `host:port` of the management listener.
    pub listen: String,
    /// Private directory with the server key, the registry of client keys and
    /// the audit log; made by `resocks5 mcp-jack init`.
    pub dir: String,
    /// Name of this server that clients sign; not derived from the address.
    pub audience: String,
    /// `required`, `optional` or `off`. Without `required` the bodies are
    /// readable on the wire, so put TLS in front for anything but loopback.
    pub encryption: String,
    pub max_connections: usize,
}

impl Default for McpJackConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1:20083".to_string(),
            dir: "mcp-jack".to_string(),
            audience: "resocks5".to_string(),
            encryption: "required".to_string(),
            max_connections: 32,
        }
    }
}

impl McpJackConfig {
    pub fn encryption(&self) -> anyhow::Result<resocks5_net::mcp_jack::Encryption> {
        resocks5_net::mcp_jack::Encryption::parse(&self.encryption).ok_or_else(|| {
            anyhow::anyhow!(
                "mcp_jack.encryption is {:?}; it must be required, optional or off",
                self.encryption
            )
        })
    }
}

fn default_listen_host() -> String {
    "127.0.0.1".to_string()
}

fn default_allowed_clients() -> String {
    "*".to_string()
}

fn allowed_clients_value<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    super::unquote_template_value(d, "*")
}
