//! Changing the main config and the proxy lists. A change is checked by
//! building routes from it before it reaches the disk, so a broken file is
//! never written.

use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use ktav::edit::{edit_value, insert_value, remove_value, EditError};
use serde_json::Value;

use crate::config::users_file::{write_atomic_text, UsersFileLock};
use crate::config::{Configs, MainConfig, ProxyListConfig};
use crate::server::bootstrap::startup::parse_proxy_list_checked;
use crate::server::connect::routes::Routes;
use resocks5_net::connect::parse_proxy_str;
use resocks5_net::types::ProxyProtocol;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConfigFile {
    Main,
    ProxyList,
}

impl ConfigFile {
    pub(super) fn from_name(name: &str) -> Result<Self> {
        match name {
            "main" => Ok(Self::Main),
            "proxy_list" => Ok(Self::ProxyList),
            _ => bail!("file must be `main` or `proxy_list`"),
        }
    }

    pub(super) fn path(self) -> &'static Path {
        Path::new(match self {
            Self::Main => crate::config::MAIN_PATH,
            Self::ProxyList => crate::config::PROXY_LIST_PATH,
        })
    }

    pub(super) fn read(self) -> Result<String> {
        std::fs::read_to_string(self.path())
            .with_context(|| format!("read {}", self.path().display()))
    }

    /// The configs as they would be with `text` in this file.
    fn configs_with(self, text: &str) -> Result<Configs> {
        let mut configs = crate::config::load_or_init()?;
        // Parser diagnostics may quote the source, which holds passwords.
        let broken = || anyhow!("{} would not parse", self.path().display());
        match self {
            Self::Main => {
                configs.main = ktav::from_str::<MainConfig>(text)
                    .map_err(|e| anyhow!("{} would not parse: {e}", self.path().display()))?;
                if configs.main.mcp_jack.enabled {
                    configs.main.mcp_jack.encryption()?;
                }
            }
            Self::ProxyList => {
                configs.proxy_list =
                    ktav::from_str::<ProxyListConfig>(text).map_err(|_| broken())?;
            }
        }
        Ok(configs)
    }

    /// Writes `text` after checking that a server could start with it.
    pub(super) fn write(self, text: &str) -> Result<()> {
        let configs = self.configs_with(text)?;
        Routes::build(&configs)?;
        let _lock = UsersFileLock::acquire(self.path())?;
        write_atomic_text(self.path(), text)
    }
}

fn edit_error(path: &str) -> impl Fn(EditError) -> anyhow::Error + '_ {
    move |_| {
        anyhow!("cannot edit `{path}` in place; check comments inside the value or its section")
    }
}

/// `text` with `value` at the dotted `path`, adding the setting and missing
/// sections.
pub(super) fn set_value(text: &str, path: &str, value: &Value) -> Result<String> {
    let encoded = ktav::ser::to_value(value)
        .map_err(|_| anyhow!("this value cannot be written to a config"))?;
    match edit_value(text, path, &encoded) {
        Ok(text) => return Ok(text),
        Err(EditError::NotFound) => {}
        Err(e) => return Err(edit_error(path)(e)),
    }
    match insert_value(text, path, &encoded) {
        Ok(text) => Ok(text),
        Err(e) => {
            let Some((parent, key)) = path.rsplit_once('.') else {
                return Err(edit_error(path)(e));
            };
            let section: serde_json::Map<String, Value> =
                [(key.to_owned(), value.clone())].into_iter().collect();
            set_value(text, parent, &Value::Object(section))
        }
    }
}

/// Equality that does not care whether a number was written as `30` or `30.0`.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        (Value::Object(a), Value::Object(b)) => a
            .iter()
            .all(|(key, a)| b.get(key).is_some_and(|b| same(a, b))),
        _ => a == b,
    }
}

/// Sets one setting of the main config by its dotted name; `null` removes it,
/// which restores the default.
pub(super) fn set_setting(path: &str, value: &Value) -> Result<()> {
    if path.is_empty() || path.split('.').any(str::is_empty) || path.contains('\\') {
        bail!("`setting` must be a dotted name such as network.connect_timeout_sec");
    }
    let source = ConfigFile::Main.read()?;
    let text = if value.is_null() {
        remove_value(&source, path).map_err(edit_error(path))?
    } else {
        set_value(&source, path, value)?
    };
    if !value.is_null() {
        // The loader ignores unknown keys, so a misspelled name would be
        // written and then do nothing.
        let parsed: MainConfig = ktav::from_str(&text)
            .map_err(|e| anyhow!("`{path}` does not accept this value: {e}"))?;
        let parsed = serde_json::to_value(&parsed).context("encode the main config")?;
        let pointer = format!("/{}", path.replace('.', "/"));
        if !parsed.pointer(&pointer).is_some_and(|now| same(value, now)) {
            bail!("there is no setting `{path}`");
        }
    }
    ConfigFile::Main.write(&text)
}

const LISTS: [(&str, ProxyProtocol); 6] = [
    ("socks5_v4", ProxyProtocol::Socks5),
    ("socks5_v6", ProxyProtocol::Socks5),
    ("http_v4", ProxyProtocol::Http),
    ("http_v6", ProxyProtocol::Http),
    ("https_v4", ProxyProtocol::Https),
    ("https_v6", ProxyProtocol::Https),
];

fn protocol_of(list: &str) -> Result<ProxyProtocol> {
    LISTS
        .iter()
        .find(|(name, _)| *name == list)
        .map(|(_, protocol)| *protocol)
        .ok_or_else(|| {
            anyhow!(
                "`list` must be one of socks5_v4, socks5_v6, http_v4, http_v6, https_v4, https_v6"
            )
        })
}

fn entries<'a>(config: &'a ProxyListConfig, list: &str) -> &'a [String] {
    match list {
        "socks5_v4" => &config.socks5_v4,
        "socks5_v6" => &config.socks5_v6,
        "http_v4" => &config.http_v4,
        "http_v6" => &config.http_v6,
        "https_v4" => &config.https_v4,
        _ => &config.https_v6,
    }
}

fn read_lists() -> Result<(String, ProxyListConfig)> {
    let source = ConfigFile::ProxyList.read()?;
    let config =
        ktav::from_str(&source).map_err(|_| anyhow!("the proxy list file does not parse"))?;
    Ok((source, config))
}

/// Appends one entry, written as in the file (`user:password@host:port`).
pub(super) fn add_upstream(list: &str, entry: &str) -> Result<()> {
    let protocol = protocol_of(list)?;
    let line = [entry.to_owned()];
    let (parsed, _) = parse_proxy_list_checked(&line, protocol, false);
    if parsed.len() != 1 || entry.contains(['\n', '\r']) {
        bail!("this is not a proxy entry: use [*]user:password@host:port[;secure_only]");
    }
    let (source, config) = read_lists()?;
    let mut all = entries(&config, list).to_vec();
    if all.iter().any(|existing| existing == entry) {
        bail!("the entry is already in {list}");
    }
    all.push(entry.to_owned());
    ConfigFile::ProxyList.write(&set_value(&source, list, &serde_json::json!(all))?)
}

/// Removes every entry of `list` with this address (and user, when given).
pub(super) fn remove_upstream(
    list: &str,
    host: &str,
    port: u16,
    user: Option<&str>,
) -> Result<usize> {
    let protocol = protocol_of(list)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let (mut source, config) = read_lists()?;
    let found: Vec<usize> = entries(&config, list)
        .iter()
        .enumerate()
        .filter(|(_, line)| {
            let entry = line.split(";secure_only").next().unwrap_or(line);
            parse_proxy_str(entry, protocol).is_ok_and(|proxy| {
                proxy.host == host
                    && proxy.port == port
                    && user.is_none_or(|user| proxy.user.as_deref() == Some(user))
            })
        })
        .map(|(index, _)| index)
        .collect();
    if found.is_empty() {
        bail!("{list} has no entry {host}:{port}");
    }
    // From the end, so the earlier indexes stay valid.
    for index in found.iter().rev() {
        let path = format!("{list}.{index}");
        source = remove_value(&source, &path).map_err(edit_error(&path))?;
    }
    ConfigFile::ProxyList.write(&source)?;
    Ok(found.len())
}
