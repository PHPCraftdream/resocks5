mod auth_config;
mod file_log_config;
mod main_config;
mod network_config;
mod tls_fragment_config;
mod upstream_auth_config;

pub use auth_config::AuthConfig;
pub use file_log_config::FileLogConfig;
pub use main_config::{MainConfig, McpJackConfig};
pub use network_config::NetworkConfig;
pub use tls_fragment_config::TlsFragmentConfig;
pub use upstream_auth_config::UpstreamAuthConfig;

/// Releases up to 0.5.2 wrote some defaults in quotes, and ktav reads the
/// quotes as part of the value; exactly that text is unquoted.
fn unquote_template_value<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
    default: &str,
) -> Result<String, D::Error> {
    let value = <String as serde::Deserialize>::deserialize(deserializer)?;
    if value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) == Some(default) {
        return Ok(default.to_string());
    }
    Ok(value)
}

pub const MAIN_PATH: &str = "resocks5.main.ktav";
/// Saved upstream health, written by the server itself.
pub const HEALTH_PATH: &str = "resocks5.health.ktav";
