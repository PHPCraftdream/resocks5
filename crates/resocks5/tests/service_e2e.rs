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
