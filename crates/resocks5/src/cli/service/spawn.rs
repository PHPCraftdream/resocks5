//! Starting the server apart from the terminal that asked for it.

use std::fs::File;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use anyhow::{Context, Result};

/// Tells a server it was started by `resocks5 start`: it serves even before
/// any upstream is configured.
pub const BACKGROUND_ENV: &str = "RESOCKS5_BACKGROUND";
/// Console output of the background server.
pub const OUTPUT_PATH: &str = "resocks5.out.log";

pub fn background(dir: &Path) -> Result<Child> {
    let log = dir.join(OUTPUT_PATH);
    // The previous run stays readable once.
    if log.exists() {
        let _ = std::fs::rename(&log, dir.join(format!("{OUTPUT_PATH}.old")));
    }
    let output = File::create(&log).with_context(|| format!("create {}", log.display()))?;
    let program = std::env::current_exe().context("own executable path")?;
    let mut command = Command::new(program);
    command
        .current_dir(dir)
        .env(BACKGROUND_ENV, "1")
        .stdin(Stdio::null())
        .stdout(output.try_clone().context("duplicate the log handle")?)
        .stderr(output);
    detach(&mut command);
    command.spawn().context("start the server process")
}

/// Its own process group: Ctrl+C in the terminal does not reach it.
#[cfg(unix)]
fn detach(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
}

#[cfg(windows)]
fn detach(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    keep_own_handles();
    command.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
}

/// Windows hands every inheritable handle to a child. Without this the server
/// would hold the caller's output pipe open, and a script reading the output
/// of `resocks5 start` would wait until the server exits.
#[cfg(windows)]
fn keep_own_handles() {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(which: u32) -> *mut c_void;
        fn SetHandleInformation(object: *mut c_void, mask: u32, flags: u32) -> i32;
    }
    const HANDLE_FLAG_INHERIT: u32 = 1;
    // STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE.
    for which in [-10i32, -11, -12] {
        // SAFETY: both calls only read their arguments; a missing or closed
        // handle makes SetHandleInformation return an error, which leaves
        // nothing to undo.
        unsafe {
            SetHandleInformation(GetStdHandle(which as u32), HANDLE_FLAG_INHERIT, 0);
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn detach(_: &mut Command) {}
