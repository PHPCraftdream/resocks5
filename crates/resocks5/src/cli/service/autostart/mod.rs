//! `resocks5 autostart on | off | status`: the system runs `resocks5 start`
//! for the current user, without administrator rights. Linux gets a systemd
//! user unit, macOS a LaunchAgent, Windows a `Run` value of the registry.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use super::{home, instance};

mod launchd;
mod systemd;
mod windows;

#[cfg(test)]
mod tests;

/// Exit code of `status` when the server does not start with the system.
const OFF: i32 = 3;

/// What the system runs: `<exe> start --dir <dir>`.
pub(crate) struct Entry {
    pub exe: String,
    pub dir: String,
}

impl Entry {
    fn new(exe: &Path, dir: &Path) -> Result<Self> {
        let text = |path: &Path| match path.to_str() {
            // Every format here is one line of text.
            Some(text) if !text.chars().any(char::is_control) => Ok(text.to_owned()),
            _ => bail!("autostart cannot store the path {path:?}"),
        };
        Ok(Self {
            exe: text(exe)?,
            dir: text(dir)?,
        })
    }

    fn command<'a>(&'a self, verb: &'a str) -> [&'a str; 4] {
        [&self.exe, verb, "--dir", &self.dir]
    }
}

/// The entry the system holds.
pub(crate) struct Registered {
    /// What it runs, for a person to read.
    pub command: String,
    /// The stored text.
    pub stored: String,
    /// Kept, but switched off by the system's own settings.
    pub blocked: bool,
}

/// The autostart of one system. There is one entry.
trait Backend {
    /// Where the entry is kept.
    fn location(&self) -> String;
    fn registered(&self) -> Result<Option<Registered>>;
    /// Writes the entry, replacing an earlier one. Touches nothing else.
    fn enable(&self, entry: &Entry) -> Result<()>;
    /// Removes the entry; none is not an error.
    fn disable(&self) -> Result<()>;
    /// Whether the stored entry runs `exe`.
    fn runs(&self, registered: &Registered, exe: &str) -> bool;
    /// Fails where this system cannot start anything by itself.
    fn available(&self) -> Result<()> {
        Ok(())
    }
    /// Tells the running system about a change; returns what the user should
    /// know.
    fn announce(&self, _enabled: bool) -> Vec<String> {
        Vec::new()
    }
}

fn system() -> Result<Box<dyn Backend>> {
    #[cfg(windows)]
    if cfg!(windows) {
        return Ok(Box::new(windows::Registry::of_user()));
    }
    if cfg!(target_os = "macos") {
        Ok(Box::new(launchd::Launchd::of_user()?))
    } else if cfg!(target_os = "linux") {
        Ok(Box::new(systemd::Systemd::of_user()?))
    } else {
        bail!("autostart is not supported on this system")
    }
}

fn own_exe() -> Result<PathBuf> {
    std::env::current_exe().context("own executable path")
}

pub fn on(dir: Option<PathBuf>) -> Result<()> {
    let dir = home::service_dir(dir)?;
    let backend = system()?;
    let entry = Entry::new(&own_exe()?, &dir)?;
    backend.available()?;
    super::private_dir(&dir)?;
    backend.enable(&entry)?;
    println!("autostart: on");
    println!("  runs:     {}", entry.command("start").join(" "));
    println!("  entry:    {}", backend.location());
    for note in backend.announce(true) {
        println!("  note:     {note}");
    }
    if instance::running(&dir).is_none() {
        println!("The server is not running now: `resocks5 start`.");
    }
    Ok(())
}

/// With `own`, only an entry that runs this very binary is removed, and
/// nothing is said otherwise: what an uninstaller needs.
pub fn off(own: bool) -> Result<()> {
    let backend = system()?;
    let Some(registered) = backend.registered()? else {
        if !own {
            println!("autostart: off");
        }
        return Ok(());
    };
    if own {
        let exe = own_exe()?;
        if !exe
            .to_str()
            .is_some_and(|exe| backend.runs(&registered, exe))
        {
            return Ok(());
        }
    }
    backend.disable()?;
    backend.announce(false);
    println!("autostart: off");
    Ok(())
}

pub fn status() -> Result<()> {
    let backend = system()?;
    let Some(registered) = backend.registered()? else {
        println!("autostart: off");
        std::process::exit(OFF);
    };
    if registered.blocked {
        println!("autostart: switched off in the system (`resocks5 autostart on` restores it)");
    } else {
        println!("autostart: on");
    }
    println!("  command:  {}", registered.command);
    println!("  entry:    {}", backend.location());
    if registered.blocked {
        std::process::exit(OFF);
    }
    Ok(())
}
