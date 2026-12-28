//! `start`, `stop`, `restart`, `status` with the real binary. CI selects the
//! tests by the module name `cli` (`.github/scripts/changed-areas.sh`).

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_resocks5");
const PATIENCE: Duration = Duration::from_secs(60);

/// A settings directory (`home`) and an unrelated current directory.
struct Sandbox {
    root: PathBuf,
    home: PathBuf,
    elsewhere: PathBuf,
}

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("resocks5-svc-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (home, elsewhere) = (root.join("home"), root.join("elsewhere"));
        fs::create_dir_all(&elsewhere).unwrap();
        Self {
            root,
            home,
            elsewhere,
        }
    }

    /// From a directory that holds nothing, as right after installation.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(BINARY);
        command
            .args(args)
            .current_dir(&self.elsewhere)
            .env("RESOCKS5_HOME", &self.home)
            .env_remove("RESOCKS5_BACKGROUND")
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        // `output` also proves that a started server does not hold the pipes.
        self.command(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let done = self.run(args);
        assert!(done.status.success(), "{args:?}: {}", text(&done));
        text(&done)
    }

    fn stopped(&self) {
        let done = self.run(&["status"]);
        assert_eq!(done.status.code(), Some(3), "{}", text(&done));
    }

    fn pid(&self) -> u32 {
        let status = self.ok(&["status"]);
        status
            .split_once("running (pid ")
            .and_then(|(_, rest)| rest.split_once(')'))
            .and_then(|(pid, _)| pid.parse().ok())
            .unwrap_or_else(|| panic!("not running: {status}"))
    }

    /// Writes a main config with a free port and returns the port.
    fn configure(&self) -> u16 {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        fs::create_dir_all(&self.home).unwrap();
        fs::write(
            self.home.join("resocks5.main.ktav"),
            format!("port: {port}\nauth: {{\n    allow_anonymous: true\n}}\n"),
        )
        .unwrap();
        port
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // Only the server of this directory, by its own control file.
        let _ = self.command(&["stop", "--now"]).output();
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn text(done: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    )
}

/// Our own foreground child.
struct Foreground(Child);

impl Drop for Foreground {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// Removes the autostart entry even when the test fails.
struct Autostart<'a>(&'a Sandbox);

impl Drop for Autostart<'_> {
    fn drop(&mut self) {
        let _ = self.0.command(&["autostart", "off"]).output();
    }
}

/// Runs the registered command line as Windows does at logon.
#[cfg(windows)]
fn by_the_system(sandbox: &Sandbox, status: &str) {
    use std::os::windows::process::CommandExt;

    let line = status
        .lines()
        .find_map(|line| line.trim().strip_prefix("command:"))
        .unwrap()
        .trim();
    // No pipes, as at logon: a server holding one would hang the test.
    let done = Command::new("cmd")
        .raw_arg(format!("/d /s /c \"{line}\""))
        .current_dir(&sandbox.elsewhere)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(done.success(), "{line}: {done}");
    sandbox.pid();
    sandbox.ok(&["stop"]);
    sandbox.stopped();
}

/// Lets the user's systemd start and stop the unit, as it does at boot.
#[cfg(target_os = "linux")]
fn by_the_system(sandbox: &Sandbox, _status: &str) {
    let uid = Command::new("id").arg("-u").output().unwrap();
    let runtime = format!("/run/user/{}", String::from_utf8_lossy(&uid.stdout).trim());
    let systemctl = |args: &[&str]| {
        Command::new("systemctl")
            .arg("--user")
            .args(args)
            .env("XDG_RUNTIME_DIR", &runtime)
            .output()
            .unwrap()
    };
    // `autostart on` asks for lingering; a runner may want root for it.
    let _ = Command::new("sh")
        .args(["-c", "sudo -n loginctl enable-linger \"$(id -un)\""])
        .output();
    // The user manager comes up shortly.
    let deadline = Instant::now() + PATIENCE;
    loop {
        let done = systemctl(&["daemon-reload"]);
        if done.status.success() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no user systemd: {}",
            text(&done)
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let done = systemctl(&["start", "resocks5.service"]);
    let journal = systemctl(&["status", "resocks5.service"]);
    assert!(done.status.success(), "{}{}", text(&done), text(&journal));
    sandbox.pid();
    let done = systemctl(&["stop", "resocks5.service"]);
    assert!(done.status.success(), "{}", text(&done));
    sandbox.stopped();
}

/// launchd of a runner has no login session; the property list is checked.
#[cfg(target_os = "macos")]
fn by_the_system(_sandbox: &Sandbox, status: &str) {
    let entry = status
        .lines()
        .find_map(|line| line.trim().strip_prefix("entry:"))
        .unwrap()
        .trim();
    let done = Command::new("plutil")
        .args(["-lint", entry])
        .output()
        .unwrap();
    assert!(done.status.success(), "{}", text(&done));
}

mod cli {
    use super::*;

    #[test]
    fn start_status_restart_stop_work_right_after_installation() {
        let sandbox = Sandbox::new("fresh");
        sandbox.stopped();
        assert!(sandbox.ok(&["stop"]).contains("not running"));

        let started = sandbox.ok(&["start"]);
        assert!(started.contains("No upstreams yet"), "{started}");
        assert!(sandbox.home.join("resocks5.main.ktav").is_file());
        assert_eq!(fs::read_dir(&sandbox.elsewhere).unwrap().count(), 0);
        TcpStream::connect(("127.0.0.1", 20082)).unwrap();

        let first = sandbox.pid();
        let status = sandbox.ok(&["status"]);
        assert!(status.contains(env!("CARGO_PKG_VERSION")), "{status}");
        assert!(sandbox.ok(&["start"]).contains("already running"));
        assert_eq!(sandbox.pid(), first);

        sandbox.ok(&["restart"]);
        assert_ne!(sandbox.pid(), first, "a restart is a new process");

        sandbox.ok(&["stop"]);
        sandbox.stopped();
        TcpStream::connect(("127.0.0.1", 20082)).unwrap_err();
        // `restart` also starts a stopped server.
        sandbox.ok(&["restart"]);
        sandbox.pid();
        sandbox.ok(&["stop", "--now"]);
        sandbox.stopped();
    }

    #[test]
    fn a_broken_config_never_takes_a_running_server_down() {
        let sandbox = Sandbox::new("broken");
        let port = sandbox.configure();
        sandbox.ok(&["start"]);
        let pid = sandbox.pid();

        let main = sandbox.home.join("resocks5.main.ktav");
        let good = fs::read_to_string(&main).unwrap();
        fs::write(&main, "port: [").unwrap();
        let refused = sandbox.run(&["restart"]);
        assert!(!refused.status.success(), "{}", text(&refused));
        assert!(
            text(&refused).contains("not restarting"),
            "{}",
            text(&refused)
        );
        assert_eq!(sandbox.pid(), pid);
        TcpStream::connect(("127.0.0.1", port)).unwrap();

        // Started from nothing, the same file is reported.
        sandbox.ok(&["stop"]);
        let failed = sandbox.run(&["start"]);
        assert!(!failed.status.success(), "{}", text(&failed));
        assert!(text(&failed).contains("did not start"), "{}", text(&failed));
        sandbox.stopped();

        fs::write(&main, good).unwrap();
        sandbox.ok(&["start"]);
        sandbox.ok(&["stop"]);
    }

    #[test]
    fn a_foreground_server_answers_to_the_same_commands() {
        let sandbox = Sandbox::new("foreground");
        sandbox.configure();
        // A bare server needs a route; a direct account is one.
        fs::write(
            sandbox.home.join("resocks5.users.ktav"),
            "users: [ { name: a, hash: init, direct: true } ]\n",
        )
        .unwrap();
        let mut server = Foreground(
            Command::new(BINARY)
                .current_dir(&sandbox.home)
                .env_remove("RESOCKS5_HOME")
                .env_remove("RESOCKS5_BACKGROUND")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + PATIENCE;
        // Not the exit code: `status` also succeeds while the server is starting.
        while !text(&sandbox.run(&["status"])).contains("running (pid ") {
            assert!(Instant::now() < deadline, "the server is not seen");
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(sandbox.pid(), server.0.id());

        sandbox.ok(&["stop"]);
        let status = loop {
            if let Some(status) = server.0.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "no exit");
            std::thread::sleep(Duration::from_millis(100));
        };
        assert!(status.success(), "a requested stop is a clean exit");
    }

    /// Writes the real per-user entry of this machine, so it runs only on a
    /// throwaway GitHub runner.
    #[test]
    fn autostart_is_registered_and_the_system_can_start_the_server() {
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            return;
        }
        let sandbox = Sandbox::new("autostart");
        sandbox.configure();
        let dir = sandbox.home.to_str().unwrap().to_owned();
        sandbox.ok(&["autostart", "off"]);
        let off = sandbox.run(&["autostart", "status"]);
        assert_eq!(off.status.code(), Some(3), "{}", text(&off));

        let _registered = Autostart(&sandbox);
        sandbox.ok(&["autostart", "on", "--dir", &dir]);
        let status = sandbox.ok(&["autostart", "status"]);
        assert!(status.contains("autostart: on"), "{status}");
        assert!(status.contains(&dir), "{status}");

        by_the_system(&sandbox, &status);

        // Ours, so the uninstaller's form removes it.
        sandbox.ok(&["autostart", "off", "--own"]);
        let off = sandbox.run(&["autostart", "status"]);
        assert_eq!(off.status.code(), Some(3), "{}", text(&off));
    }

    #[test]
    fn users_and_mcp_jack_follow_the_server_directory() {
        let sandbox = Sandbox::new("follow");
        sandbox.configure();
        sandbox.ok(&["users", "add-init", "bob"]);
        let users = fs::read_to_string(sandbox.home.join("resocks5.users.ktav")).unwrap();
        assert!(users.contains("bob"), "{users}");
        sandbox.ok(&["mcp-jack", "init"]);
        assert!(sandbox.home.join("mcp-jack/server.seed").is_file());
        assert_eq!(fs::read_dir(&sandbox.elsewhere).unwrap().count(), 0);
    }
}
