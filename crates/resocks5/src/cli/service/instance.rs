//! What a running server tells about itself in its directory, and how it is
//! asked to stop: plain files, so it works alike on every system.
//!
//! - `resocks5.run.lock` — held by the server for its whole life; the only
//!   proof that it runs (the system releases it when the process dies).
//! - `resocks5.run` — who runs: pid, version, listener.
//! - `resocks5.stop` — a request to stop, addressed to one pid.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::config::users_file::{write_atomic_text, UsersFileLock};

pub const RUN_PATH: &str = "resocks5.run";
pub const STOP_PATH: &str = "resocks5.stop";
/// How often a server looks for a stop request.
const POLL: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    pub pid: u32,
    pub version: String,
    /// The bound proxy listener.
    pub listen: String,
    /// The management listener, empty when off.
    pub management: String,
    /// Unix seconds.
    pub started: u64,
    pub upstreams: usize,
    pub accounts: usize,
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The registration of this server in its directory.
pub struct Instance {
    dir: PathBuf,
    _lock: UsersFileLock,
}

impl Instance {
    /// Registers in `dir`. `None` when another server already has: this one
    /// then runs, but `stop` and `status` do not see it.
    pub fn register(dir: &Path) -> Option<Self> {
        let lock = UsersFileLock::acquire_with_timeout(&dir.join(RUN_PATH), Duration::from_secs(2));
        match lock {
            Ok(lock) => {
                let _ = std::fs::remove_file(dir.join(STOP_PATH));
                let _ = std::fs::remove_file(dir.join(RUN_PATH));
                Some(Self {
                    dir: dir.to_path_buf(),
                    _lock: lock,
                })
            }
            Err(error) => {
                println!(
                    "warning: `resocks5 stop` and `status` will not see this server: {error:#}"
                );
                None
            }
        }
    }

    /// Announces the bound server.
    pub fn ready(&self, record: &Record) {
        let written = ktav::to_string(record)
            .context("encode the run record")
            .and_then(|text| write_atomic_text(&self.dir.join(RUN_PATH), &text));
        if let Err(error) = written {
            println!("warning: cannot write {RUN_PATH}: {error:#}");
        }
    }

    /// Resolves when this process is asked to stop; `true` asks to cut the
    /// open tunnels as well. It can be awaited again for a further request.
    pub async fn stop_requested(&self) -> bool {
        let path = self.dir.join(STOP_PATH);
        let pid = std::process::id();
        loop {
            if let Ok(text) = std::fs::read_to_string(&path) {
                let mut words = text.split_whitespace();
                if words.next().and_then(|word| word.parse().ok()) == Some(pid) {
                    let now = words.next() == Some("now");
                    let _ = std::fs::remove_file(&path);
                    return now;
                }
            }
            tokio::time::sleep(POLL).await;
        }
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.dir.join(RUN_PATH));
    }
}

/// The server registered in `dir`: `None` when none runs, `Some(None)` when
/// one runs but has not announced itself yet.
pub fn running(dir: &Path) -> Option<Option<Record>> {
    let run = dir.join(RUN_PATH);
    // Never create files just to look.
    if !crate::config::users_file::sibling_path(&run, ".lock").exists() {
        return None;
    }
    if UsersFileLock::acquire_with_timeout(&run, Duration::ZERO).is_ok() {
        return None;
    }
    Some(
        std::fs::read_to_string(&run)
            .ok()
            .and_then(|text| ktav::from_str(&text).ok()),
    )
}

/// Asks the server `pid` of `dir` to stop.
pub fn request_stop(dir: &Path, pid: u32, now: bool) -> Result<()> {
    let text = if now {
        format!("{pid} now\n")
    } else {
        format!("{pid}\n")
    };
    write_atomic_text(&dir.join(STOP_PATH), &text)
}
