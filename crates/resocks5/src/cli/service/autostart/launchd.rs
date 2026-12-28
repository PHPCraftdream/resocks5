//! A LaunchAgent, which launchd reads at every login.

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

use anyhow::{Context, Result};

use super::{Backend, Entry, Registered};

const LABEL: &str = "io.github.phpcraftdream.resocks5";

pub(crate) struct Launchd {
    /// `~/Library/LaunchAgents`.
    pub dir: PathBuf,
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// `AbandonProcessGroup` keeps launchd from ending the server when
/// `resocks5 start` exits.
pub(crate) fn plist(entry: &Entry) -> String {
    let words: String = entry
        .command("start")
        .iter()
        .map(|word| format!("\t\t<string>{}</string>\n", escape(word)))
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
         \t<key>Label</key>\n\t<string>{LABEL}</string>\n\
         \t<key>ProgramArguments</key>\n\t<array>\n{words}\t</array>\n\
         \t<key>RunAtLoad</key>\n\t<true/>\n\
         \t<key>AbandonProcessGroup</key>\n\t<true/>\n\
         </dict>\n</plist>\n"
    )
}

impl Launchd {
    pub fn of_user() -> Result<Self> {
        let home = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .context("cannot tell the user directory: HOME is not set")?;
        Ok(Self {
            dir: PathBuf::from(home).join("Library/LaunchAgents"),
        })
    }

    fn file(&self) -> PathBuf {
        self.dir.join(format!("{LABEL}.plist"))
    }
}

impl Backend for Launchd {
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
            .split_once("<array>")
            .and_then(|(_, rest)| rest.split_once("</array>"))
            .map(|(array, _)| {
                array
                    .lines()
                    .filter_map(|line| {
                        line.trim()
                            .strip_prefix("<string>")?
                            .strip_suffix("</string>")
                    })
                    .map(unescape)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        Ok(Some(Registered {
            command,
            stored,
            blocked: false,
        }))
    }

    fn enable(&self, entry: &Entry) -> Result<()> {
        fs::create_dir_all(&self.dir).with_context(|| format!("create {}", self.dir.display()))?;
        fs::write(self.file(), plist(entry)).with_context(|| format!("write {}", self.location()))
    }

    fn disable(&self) -> Result<()> {
        match fs::remove_file(self.file()) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                Err(error).with_context(|| format!("remove {}", self.location()))
            }
            _ => Ok(()),
        }
    }

    fn runs(&self, registered: &Registered, exe: &str) -> bool {
        let first = format!("<array>\n\t\t<string>{}</string>", escape(exe));
        registered.stored.contains(&first)
    }

    fn announce(&self, enabled: bool) -> Vec<String> {
        if enabled {
            vec!["starts at your login".to_owned()]
        } else {
            Vec::new()
        }
    }
}
