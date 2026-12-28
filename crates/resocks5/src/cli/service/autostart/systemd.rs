//! A systemd user unit. It is a oneshot that stays active: `resocks5 start`
//! leaves the server behind, and `resocks5 restart` may replace it.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use super::{Backend, Entry, Registered};

const UNIT: &str = "resocks5.service";

pub(crate) struct Systemd {
    /// The directory of the user units.
    pub dir: PathBuf,
}

/// One word of a command line of a unit: `%` starts a specifier.
fn quote(word: &str) -> String {
    let escaped = word
        .replace('\\', r"\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    format!("\"{escaped}\"")
}

fn command_line(entry: &Entry, verb: &str) -> String {
    let mut words = entry.command(verb).map(quote);
    // `$` starts a variable, except in the executable.
    for word in &mut words[1..] {
        *word = word.replace('$', "$$");
    }
    words.join(" ")
}

pub(crate) fn unit(entry: &Entry) -> String {
    format!(
        "# Written by `resocks5 autostart on`.\n\
         [Unit]\nDescription=resocks5 proxy\n\n\
         [Service]\nType=oneshot\nRemainAfterExit=yes\n\
         ExecStart={}\nExecStop={}\n\n\
         [Install]\nWantedBy=default.target\n",
        command_line(entry, "start"),
        command_line(entry, "stop"),
    )
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(error).with_context(|| format!("remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

impl Systemd {
    pub fn of_user() -> Result<Self> {
        let var = |name| std::env::var_os(name).filter(|value| !value.is_empty());
        let config = var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| var("HOME").map(|home| PathBuf::from(home).join(".config")))
            .context("cannot tell the user directory: HOME is not set")?;
        Ok(Self {
            dir: config.join("systemd/user"),
        })
    }

    fn file(&self) -> PathBuf {
        self.dir.join(UNIT)
    }

    /// The link `systemctl enable` would make; made here, so that no user bus
    /// is needed.
    fn wanted(&self) -> PathBuf {
        self.dir.join("default.target.wants").join(UNIT)
    }
}

/// Runs a system tool; `false` when it is missing or fails.
fn run(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .output()
        .is_ok_and(|done| done.status.success())
}

impl Backend for Systemd {
    fn location(&self) -> String {
        self.file().display().to_string()
    }

    fn registered(&self) -> Result<Option<Registered>> {
        let stored = match fs::read_to_string(self.file()) {
            Ok(stored) => stored,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("read {}", self.location())),
        };
        let command = stored
            .lines()
            .find_map(|line| line.strip_prefix("ExecStart="))
            .unwrap_or_default()
            .to_owned();
        Ok(Some(Registered {
            command,
            blocked: fs::symlink_metadata(self.wanted()).is_err(),
            stored,
        }))
    }

    fn enable(&self, entry: &Entry) -> Result<()> {
        let wanted = self.wanted();
        let links = wanted.parent().unwrap_or(&self.dir);
        fs::create_dir_all(links).with_context(|| format!("create {}", links.display()))?;
        fs::write(self.file(), unit(entry))
            .with_context(|| format!("write {}", self.location()))?;
        remove(&wanted)?;
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(Path::new("..").join(UNIT), &wanted);
        // Only tests reach this elsewhere.
        #[cfg(not(unix))]
        let linked = fs::write(&wanted, "");
        linked.with_context(|| format!("link {}", wanted.display()))
    }

    fn disable(&self) -> Result<()> {
        remove(&self.wanted())?;
        remove(&self.file())
    }

    fn runs(&self, registered: &Registered, exe: &str) -> bool {
        let line = format!("\nExecStart={} ", quote(exe));
        registered.stored.contains(&line)
    }

    fn available(&self) -> Result<()> {
        if Path::new("/run/systemd/system").is_dir() {
            return Ok(());
        }
        bail!(
            "autostart needs systemd, which does not run here. With cron, add the line\n  \
             @reboot resocks5 start --dir <settings directory>\nwith `crontab -e`."
        )
    }

    fn announce(&self, enabled: bool) -> Vec<String> {
        // Without a user bus the unit is read at the next login anyway.
        run("systemctl", &["--user", "daemon-reload"]);
        // Lingering starts user units at boot, before anyone logs in.
        if !enabled || run("loginctl", &["enable-linger"]) {
            return Vec::new();
        }
        vec![
            "starts at your login only; for a start at boot run `sudo loginctl enable-linger $USER`"
                .to_owned(),
        ]
    }
}
