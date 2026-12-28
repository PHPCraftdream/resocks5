//! `resocks5 start | stop | restart | status`: the server in the background.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

pub mod autostart;
pub mod home;
pub mod instance;
pub mod spawn;

#[cfg(test)]
mod tests;

use instance::Record;

/// Longest wait for a started server to announce itself.
const START_WAIT: Duration = Duration::from_secs(30);
/// A plain stop lets open tunnels finish for up to 30 s.
const STOP_WAIT: Duration = Duration::from_secs(45);
const POLL: Duration = Duration::from_millis(100);
/// Exit code of `status` when nothing runs.
const STOPPED: i32 = 3;

pub fn start(dir: Option<PathBuf>) -> Result<()> {
    let dir = home::service_dir(dir)?;
    if let Some(record) = instance::running(&dir) {
        println!("already running{}", pid_of(record.as_ref()));
        return Ok(());
    }
    launch(&dir)
}

pub fn stop(dir: Option<PathBuf>, now: bool) -> Result<()> {
    let dir = home::service_dir(dir)?;
    if instance::running(&dir).is_none() {
        println!("not running ({})", dir.display());
        return Ok(());
    }
    halt(&dir, now)
}

pub fn restart(dir: Option<PathBuf>, now: bool) -> Result<()> {
    let dir = home::service_dir(dir)?;
    if instance::running(&dir).is_some() {
        // A config the server could not start with must not take it down.
        check(&dir).context("not restarting: the running server stays")?;
        halt(&dir, now)?;
    }
    launch(&dir)
}

pub fn status(dir: Option<PathBuf>) -> Result<()> {
    let dir = home::service_dir(dir)?;
    let Some(record) = instance::running(&dir) else {
        println!("stopped ({})", dir.display());
        std::process::exit(STOPPED);
    };
    let Some(record) = record else {
        println!("starting ({})", dir.display());
        return Ok(());
    };
    println!("running (pid {})", record.pid);
    println!("  version:    {}", record.version);
    println!("  listen:     {}", record.listen);
    if !record.management.is_empty() {
        println!("  management: {}", record.management);
    }
    println!(
        "  uptime:     {} s",
        instance::unix_now().saturating_sub(record.started)
    );
    println!("  settings:   {}", dir.display());
    if record.version != env!("CARGO_PKG_VERSION") {
        println!(
            "installed version is {}: `resocks5 restart` puts it into use",
            env!("CARGO_PKG_VERSION")
        );
    }
    Ok(())
}

fn pid_of(record: Option<&Record>) -> String {
    record.map_or_else(String::new, |record| format!(" (pid {})", record.pid))
}

/// The configs of `dir` must be able to start a server.
fn check(dir: &Path) -> Result<()> {
    std::env::set_current_dir(dir).with_context(|| format!("enter {}", dir.display()))?;
    crate::server::connect::routes::serve_without_routes();
    let configs = crate::config::load_or_init()?;
    crate::server::connect::routes::Routes::build(&configs)?;
    crate::server::bootstrap::check_management(&configs.main.mcp_jack)
}

fn launch(dir: &Path) -> Result<()> {
    private_dir(dir)?;
    let mut child = spawn::background(dir)?;
    let deadline = Instant::now() + START_WAIT;
    loop {
        if let Some(Some(record)) = instance::running(dir) {
            if record.pid == child.id() {
                report(dir, &record);
                return Ok(());
            }
        }
        if let Some(status) = child.try_wait().context("watch the server process")? {
            bail!("the server did not start ({status}):\n{}", output_tail(dir));
        }
        if Instant::now() >= deadline {
            // Our own child: it has not come up, so it goes.
            let _ = child.kill();
            let _ = child.wait();
            bail!("the server did not come up in time:\n{}", output_tail(dir));
        }
        std::thread::sleep(POLL);
    }
}

fn report(dir: &Path, record: &Record) {
    println!(
        "started (pid {}), listening on {}",
        record.pid, record.listen
    );
    println!("settings: {}", dir.display());
    if record.upstreams == 0 && record.accounts == 0 {
        println!();
        println!("No upstreams yet, so requests are refused. Add them to");
        println!("  {}", dir.join(crate::config::PROXY_LIST_PATH).display());
        println!("and run `resocks5 restart`, or manage the server online:");
        println!("  `resocks5 mcp-jack init`, then set mcp_jack.enabled: true.");
    }
}

fn output_tail(dir: &Path) -> String {
    let text = std::fs::read_to_string(dir.join(spawn::OUTPUT_PATH)).unwrap_or_default();
    let mut lines: Vec<&str> = text.lines().rev().take(20).collect();
    lines.reverse();
    lines.join("\n")
}

fn private_dir(dir: &Path) -> Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("protect {}", dir.display()))?;
    }
    Ok(())
}

/// Asks the running server to stop and waits until it is gone.
fn halt(dir: &Path, now: bool) -> Result<()> {
    let started = Instant::now();
    let mut asked = None;
    let mut told = false;
    loop {
        let Some(record) = instance::running(dir) else {
            println!("stopped");
            return Ok(());
        };
        if let (None, Some(record)) = (asked, &record) {
            instance::request_stop(dir, record.pid, now)?;
            asked = Some(record.pid);
        }
        if started.elapsed() >= STOP_WAIT {
            bail!("the server{} has not stopped", pid_of(record.as_ref()));
        }
        if !told && !now && started.elapsed() >= Duration::from_secs(2) {
            println!("waiting for open tunnels (up to 30 s; --now cuts them)…");
            told = true;
        }
        std::thread::sleep(POLL);
    }
}
