//! Which directory holds the settings of a command.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Names the settings directory for every command but the bare server.
pub const HOME_ENV: &str = "RESOCKS5_HOME";

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// The per-user directory of this system.
fn user_dir() -> Result<PathBuf> {
    let dir = if cfg!(windows) {
        env_path("APPDATA")
    } else if cfg!(target_os = "macos") {
        env_path("HOME").map(|home| home.join("Library/Application Support"))
    } else {
        env_path("XDG_CONFIG_HOME").or_else(|| env_path("HOME").map(|home| home.join(".config")))
    };
    Ok(dir
        .context("cannot tell the user directory: set RESOCKS5_HOME or give --dir")?
        .join("resocks5"))
}

/// Whether `dir` already is a settings directory.
pub(super) fn has_settings(dir: &Path) -> bool {
    dir.join(crate::config::MAIN_PATH).is_file() || dir.join(crate::config::USERS_PATH).is_file()
}

/// The choice itself: `--dir`, else `RESOCKS5_HOME`, else the current
/// directory when it holds settings, else the user directory.
pub(super) fn pick(
    explicit: Option<PathBuf>,
    named: Option<PathBuf>,
    current: &Path,
    user: &Path,
) -> PathBuf {
    let chosen = explicit.or(named).unwrap_or_else(|| {
        if has_settings(current) {
            current.to_path_buf()
        } else {
            user.to_path_buf()
        }
    });
    current.join(chosen)
}

/// The directory of the background server: `start`, `stop`, `restart`,
/// `status`. It need not exist yet.
pub fn service_dir(explicit: Option<PathBuf>) -> Result<PathBuf> {
    let current = std::env::current_dir().context("current directory")?;
    let named = env_path(HOME_ENV);
    // The user directory is only needed when nothing else names one.
    let user = if explicit.is_some() || named.is_some() || has_settings(&current) {
        current.clone()
    } else {
        user_dir()?
    };
    Ok(pick(explicit, named, &current, &user))
}

/// The directory `users` and `mcp-jack` act on. Before anything was set up in
/// the user directory they keep working in the current one.
pub fn settings_dir() -> Result<PathBuf> {
    let current = std::env::current_dir().context("current directory")?;
    if env_path(HOME_ENV).is_none() && !has_settings(&current) {
        if let Ok(user) = user_dir() {
            if has_settings(&user) {
                eprintln!("settings: {}", user.display());
                return Ok(user);
            }
        }
        return Ok(current);
    }
    service_dir(None)
}
