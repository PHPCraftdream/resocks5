//! Online management end to end: the real binary, managed only through
//! `resocks5 mcp-jack …`. CI selects the tests by the module names `cli` and
//! `server` (`.github/scripts/changed-areas.sh`).

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{json, Value};

const BINARY: &str = env!("CARGO_BIN_EXE_resocks5");
const PATIENCE: Duration = Duration::from_secs(60);

/// A working directory of its own, removed afterwards.
struct Workdir(PathBuf);

impl Workdir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        // The key commands refuse symlinked ancestors (macOS `/var`).
        #[cfg(unix)]
        let base = base.canonicalize().unwrap();
        let path = base.join(format!("resocks5-e2e-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(BINARY)
            .args(args)
            .current_dir(&self.0)
            .env_remove("RESOCKS5_HOME")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// Runs a command that must succeed and returns its standard output.
    fn ok(&self, args: &[&str]) -> String {
        let done = self.run(args);
        assert!(done.status.success(), "{args:?}: {}", text(&done));
        String::from_utf8(done.stdout).unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let out = self.ok(args);
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{args:?}: {e}: {out}"))
    }

    /// Runs a command that must fail and returns everything it printed.
    fn refused(&self, args: &[&str]) -> String {
        let done = self.run(args);
        assert!(
            !done.status.success(),
            "{args:?} succeeded: {}",
            text(&done)
        );
        text(&done)
    }

    /// A tool call whose arguments do not go over the command line.
    fn call(&self, tool: &str, args: &Value) -> Value {
        fs::write(self.file("args.json"), args.to_string()).unwrap();
        self.json(&["mcp-jack", "call", tool, "--args-file", "args.json"])
    }
}

impl Drop for Workdir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(done: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    )
}

/// Our own child process; killed by its handle if a test fails.
struct Server {
    child: Child,
    output: PathBuf,
}

impl Server {
    fn start(dir: &Workdir) -> Self {
        let output = dir.file("stdout.txt");
        let file = fs::File::create(&output).unwrap();
        let child = Command::new(BINARY)
            .current_dir(&dir.0)
            .env_remove("RESOCKS5_HOME")
            .stdin(Stdio::null())
            .stdout(file.try_clone().unwrap())
            .stderr(file)
            .spawn()
            .unwrap();
        let server = Self { child, output };
        server.wait_starts(1);
        server
    }

    fn log(&self) -> String {
        fs::read_to_string(&self.output).unwrap_or_default()
    }

    /// Waits until the listener has announced itself `count` times. The
    /// management listener is bound before that line.
    fn wait_starts(&self, count: usize) {
        let deadline = Instant::now() + PATIENCE;
        while self.log().matches("Server started on ").count() < count {
            assert!(
                Instant::now() < deadline,
                "no start {count}:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_exit(mut self) {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "{status}:\n{}", self.log());
                return;
            }
            assert!(Instant::now() < deadline, "no exit:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A listener that stands for an upstream: it accepts and stays silent.
fn silent_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let held: Vec<_> = listener.incoming().filter_map(Result::ok).collect();
        drop(held);
    });
    port
}

fn echo_target() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().filter_map(Result::ok) {
            std::thread::spawn(move || {
                let mut writer = stream.try_clone().unwrap();
                let mut reader = stream;
                let _ = std::io::copy(&mut reader, &mut writer);
            });
        }
    });
    port
}

/// An HTTP CONNECT tunnel through the proxy, or the refusing status line.
fn connect(proxy: u16, target: u16, user: &str, password: &str) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    let request = format!(
        "CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\
         Proxy-Authorization: Basic {basic}\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).map_err(|e| e.to_string())? == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    if head.starts_with("HTTP/1.1 200") {
        Ok(stream)
    } else {
        Err(head.lines().next().unwrap_or_default().to_owned())
    }
}

fn echoes(stream: &mut TcpStream) -> bool {
    let mut answer = [0u8; 4];
    stream.write_all(b"ping").is_ok()
        && stream.read_exact(&mut answer).is_ok()
        && &answer == b"ping"
}

struct Setup {
    dir: Workdir,
    proxy: u16,
    upstream: u16,
}

/// Configs with one upstream and an initialized, enabled management.
fn setup(tag: &str) -> Setup {
    let dir = Workdir::new(tag);
    let (proxy, management, upstream) = (free_port(), free_port(), silent_upstream());
    fs::write(
        dir.file("resocks5.main.ktav"),
        format!(
            "## comment that must survive\n\
             port: {proxy}\n\
             listen_host: 127.0.0.1\n\
             auth: {{\n    allow_anonymous: true\n}}\n\
             network: {{\n    health_save_sec: 1\n    connect_timeout_sec: 10\n    tunnel_idle_timeout_sec: 0\n}}\n\
             file_log: {{\n    enabled: true\n    path: server.log\n    also_console: true\n}}\n\
             mcp_jack: {{\n    enabled: true\n    listen: 127.0.0.1:{management}\n}}\n"
        ),
    )
    .unwrap();
    fs::write(
        dir.file("resocks5.proxy_list.ktav"),
        format!("socks5_v4: [\n    127.0.0.1:{upstream}\n]\n"),
    )
    .unwrap();
    dir.ok(&["mcp-jack", "init"]);
    Setup {
        dir,
        proxy,
        upstream,
    }
}

fn upstreams(dir: &Workdir) -> Vec<Value> {
    dir.json(&["mcp-jack", "upstream", "list"])["upstreams"]
        .as_array()
        .unwrap()
        .clone()
}

mod cli {
    use super::*;

    #[test]
    fn offline_keys_are_managed_without_a_server() {
        let Setup { dir, .. } = setup("offline");
        assert!(dir.refused(&["mcp-jack", "init"]).contains("already"));

        dir.ok(&["mcp-jack", "creds", "add", "bob"]);
        let list = dir.ok(&["mcp-jack", "creds", "list"]);
        assert!(list.contains("admin") && list.contains("bob"), "{list}");
        assert!(dir.file("mcp-jack/clients/bob/client.json").is_file());
        dir.refused(&["mcp-jack", "creds", "add", "bob"]);
        dir.refused(&["mcp-jack", "creds", "add", "Bad Name"]);

        dir.ok(&["mcp-jack", "creds", "set-admin", "bob", "true"]);
        dir.ok(&["mcp-jack", "creds", "revoke", "bob"]);
        assert!(!dir.ok(&["mcp-jack", "creds", "list"]).contains("bob"));
        dir.refused(&["mcp-jack", "creds", "revoke", "bob"]);
        let last = dir.ok(&["mcp-jack", "creds", "revoke", "admin"]);
        assert!(last.contains("no administrator key is left"), "{last}");

        dir.ok(&["mcp-jack", "invite", "--out", "invite.txt"]);
        assert_eq!(fs::read(dir.file("invite.txt")).unwrap().len(), 43);
        dir.refused(&["mcp-jack", "invite", "--out", "invite.txt"]);
    }
}

/// The key pair of RFC 8032, test 1.
const SEED: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
const PUBLIC: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

/// Registers the key by its public half and returns the client config its owner
/// puts together from the answer.
fn imported_config(dir: &Workdir) -> String {
    let import = |name: &'static str, key: &'static str| {
        ["mcp-jack", "creds", "import", name, "--public-key", key]
    };
    let answer = dir.json(&import("phone", PUBLIC));
    assert_eq!(answer["user"]["public_key"], PUBLIC);
    dir.refused(&import("phone", PUBLIC));
    dir.refused(&import("again", PUBLIC));
    dir.refused(&import("short", "AAAA"));
    owner_config(dir, &answer)
}

fn owner_config(dir: &Workdir, answer: &Value) -> String {
    let keys = dir.file("phone");
    fs::create_dir_all(&keys).unwrap();
    let seed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(SEED)
        .unwrap();
    fs::write(keys.join("client.seed"), seed).unwrap();
    let config = json!({
        "version": 1,
        "endpoint": answer["url"],
        "aud": answer["audience"],
        "server_public_key": answer["server_public_key"],
        "server_kid": answer["server_kid"],
        "key_file": keys.join("client.seed"),
        "key_format": "raw-seed",
        "call_timeout_ms": 30_000,
        "encryption": answer["encryption"],
    });
    let file = keys.join("client.json");
    fs::write(&file, config.to_string()).unwrap();
    file.to_str().unwrap().to_owned()
}

/// A reader key made online with the protocol's own commands.
fn reader_config(dir: &Workdir) -> String {
    let keys = dir.file("mcp-jack/clients/viewer");
    fs::create_dir_all(&keys).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let secret = keys.join("client.seed");
    let public = keys.join("user.public.json");
    let admin = dir.file("mcp-jack/clients/admin/client.json");
    let path = |p: &Path| p.to_str().unwrap().to_owned();
    dir.ok(&[
        "mcp-jack",
        "admin",
        "keygen",
        "user",
        "--secret",
        &path(&secret),
        "--public",
        &path(&public),
    ]);
    dir.ok(&[
        "mcp-jack",
        "admin",
        "user-create",
        "--config",
        &path(&admin),
        "--public",
        &path(&public),
        "--name",
        "viewer",
        "--admin",
        "false",
    ]);
    let mut config: Value = serde_json::from_slice(&fs::read(&admin).unwrap()).unwrap();
    config["key_file"] = json!(path(&secret));
    let file = dir.file("viewer.json");
    fs::write(&file, config.to_string()).unwrap();
    path(&file)
}

mod server {
    use super::*;

    /// From an empty directory to a managed server with one command.
    #[test]
    fn one_command_turns_the_management_on() {
        let dir = Workdir::new("enable");
        let url = format!("http://127.0.0.1:{}/mcp-jack", free_port());
        let import = |name: &str, key: &str| {
            [
                "mcp-jack",
                "creds",
                "import",
                name,
                "--public-key",
                key,
                "--admin",
                "--enable",
                "--url",
                &url,
            ]
            .map(str::to_owned)
        };
        let run = |args: [String; 10]| dir.run(&args.each_ref().map(String::as_str));

        // A refused key changes no setting.
        assert!(!run(import("phone", "AAAA")).status.success());
        let config = || fs::read_to_string(dir.file("resocks5.main.ktav")).unwrap();
        assert!(config().contains("enabled: false\n    listen: 127.0.0.1:20083"));

        let done = run(import("phone", PUBLIC));
        assert!(done.status.success(), "{}", text(&done));
        let answer: Value = serde_json::from_slice(&done.stdout).unwrap();
        assert_eq!(answer["url"], url);
        assert_eq!(answer["encryption"], "required");
        let enabled = config();
        assert!(enabled.contains("## Online management over mcp-jack"));

        // The proxy port of the default config may be taken on this machine.
        let proxy = format!("port: {}", free_port());
        fs::write(
            dir.file("resocks5.main.ktav"),
            enabled.replacen("port: 20082", &proxy, 1),
        )
        .unwrap();
        // In the foreground a server without upstreams does not start.
        fs::write(
            dir.file("resocks5.proxy_list.ktav"),
            format!("socks5_v4: [\n    127.0.0.1:{}\n]\n", silent_upstream()),
        )
        .unwrap();
        let phone = owner_config(&dir, &answer);
        let server = Server::start(&dir);
        dir.ok(&["mcp-jack", "account", "list", "--client", &phone]);
        dir.ok(&["mcp-jack", "shutdown", "--client", &phone]);
        server.wait_exit();
    }

    #[test]
    fn a_running_server_is_fully_managed() {
        let Setup {
            dir,
            proxy,
            upstream,
        } = setup("online");
        let target = echo_target();
        let phone = imported_config(&dir);
        let server = Server::start(&dir);
        dir.ok(&["mcp-jack", "status", "--client", &phone]);
        // Without --admin the key only reads.
        dir.refused(&["mcp-jack", "account", "list", "--client", &phone]);

        let status = dir.json(&["mcp-jack", "status"]);
        assert_eq!(status["groups"][0]["group"], "v4", "{status}");
        assert_eq!(status["listen"], format!("127.0.0.1:{proxy}"));
        let tools = dir.ok(&["mcp-jack", "tools"]);
        assert!(tools.contains("server.restart"), "{tools}");
        dir.refused(&["mcp-jack", "call", "server.nothing"]);
        // The running server owns its directory.
        assert!(dir
            .refused(&["mcp-jack", "creds", "add", "late"])
            .contains("in use"));

        // A reader looks and changes nothing.
        let viewer = reader_config(&dir);
        dir.ok(&["mcp-jack", "status", "--client", &viewer]);
        dir.ok(&["mcp-jack", "upstream", "list", "--client", &viewer]);
        for args in [
            &["mcp-jack", "shutdown"][..],
            &["mcp-jack", "config", "read", "proxy_list"][..],
            &["mcp-jack", "account", "list"][..],
        ] {
            let mut args = args.to_vec();
            args.extend(["--client", &viewer]);
            dir.refused(&args);
        }

        upstream_commands(&dir, upstream);
        let password = account_commands(&dir, proxy, target);
        config_commands(&dir, proxy, target, &password);

        let logs = dir.json(&["mcp-jack", "logs", "--lines", "1000"]);
        assert!(logs.to_string().contains("Server started on"), "{logs}");
        let audit = fs::read_to_string(dir.file("mcp-jack/audit.jsonl")).unwrap();
        assert!(audit.contains("upstream.add"), "{audit}");
        assert!(audit.contains("\"failure\""), "{audit}");

        // A reload keeps open tunnels.
        let mut tunnel = connect(proxy, target, "carol", &password).unwrap();
        assert!(echoes(&mut tunnel));
        assert_eq!(dir.json(&["mcp-jack", "reload"])["applied"], true);
        assert!(echoes(&mut tunnel), "a reload cut a tunnel");

        // A restart applies what a reload cannot, and keeps open tunnels.
        let set = dir.json(&[
            "mcp-jack",
            "config",
            "set",
            "network.max_concurrent_clients",
            "100",
        ]);
        assert_eq!(
            set["restart_required"][0], "network.max_concurrent_clients",
            "{set}"
        );
        dir.ok(&["mcp-jack", "restart"]);
        server.wait_starts(2);
        assert_eq!(dir.json(&["mcp-jack", "status"])["clients"]["max"], 100);
        assert!(echoes(&mut tunnel), "a plain restart cut a tunnel");

        let mut second = connect(proxy, target, "carol", &password).unwrap();
        assert!(echoes(&mut second));
        dir.ok(&["mcp-jack", "restart", "--drop-connections"]);
        server.wait_starts(3);
        assert!(!echoes(&mut second), "the tunnel was to be dropped");
        // The one kept over the first restart is cut as well.
        assert!(!echoes(&mut tunnel), "an older tunnel survived the cut");

        dir.ok(&["mcp-jack", "shutdown"]);
        server.wait_exit();
        assert!(dir.file("resocks5.health.ktav").is_file());
    }
}

fn upstream_commands(dir: &Workdir, first: u16) {
    let second = silent_upstream();
    let entry = format!("user:secret-word@127.0.0.1:{second}");
    let added = dir.json(&["mcp-jack", "upstream", "add", "socks5_v4", &entry]);
    assert_eq!(added["applied"], true, "{added}");
    let listed = upstreams(dir);
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert!(!json!(listed).to_string().contains("secret-word"));
    dir.refused(&["mcp-jack", "upstream", "add", "socks5_v4", &entry]);
    dir.refused(&["mcp-jack", "upstream", "add", "socks5_v4", "nonsense"]);
    dir.refused(&["mcp-jack", "upstream", "add", "socks9", "127.0.0.1:1"]);

    let port = second.to_string();
    let state = |dir: &Workdir| {
        upstreams(dir)
            .iter()
            .find(|u| u["port"] == second)
            .map(|u| u["state"].clone())
            .unwrap()
    };
    dir.ok(&["mcp-jack", "upstream", "quarantine", "127.0.0.1", &port]);
    assert_eq!(state(dir), "quarantined");
    dir.ok(&["mcp-jack", "upstream", "release", "127.0.0.1", &port]);
    assert_eq!(state(dir), "alive");
    dir.refused(&["mcp-jack", "upstream", "release", "127.0.0.1", "1"]);

    dir.ok(&[
        "mcp-jack",
        "upstream",
        "remove",
        "socks5_v4",
        "127.0.0.1",
        &port,
    ]);
    let listed = upstreams(dir);
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0]["port"], first);
    dir.refused(&[
        "mcp-jack",
        "upstream",
        "remove",
        "socks5_v4",
        "127.0.0.1",
        &port,
    ]);
}

/// Leaves a direct account `carol` and returns its password.
fn account_commands(dir: &Workdir, proxy: u16, target: u16) -> String {
    let password = "first-password-0123456789".to_owned();
    let added = dir.call(
        "account.add",
        &json!({ "name": "carol", "password": password }),
    );
    assert_eq!(added["applied"], true, "{added}");
    dir.ok(&["mcp-jack", "account", "update", "carol", "--direct", "true"]);
    let mut tunnel = connect(proxy, target, "carol", &password).unwrap();
    assert!(echoes(&mut tunnel));
    drop(tunnel);

    dir.ok(&[
        "mcp-jack",
        "account",
        "update",
        "carol",
        "--enabled",
        "false",
    ]);
    connect(proxy, target, "carol", &password).unwrap_err();
    dir.ok(&[
        "mcp-jack",
        "account",
        "update",
        "carol",
        "--enabled",
        "true",
    ]);
    dir.ok(&[
        "mcp-jack",
        "account",
        "update",
        "carol",
        "--allowed-clients",
        "10.0.0.1",
    ]);
    connect(proxy, target, "carol", &password).unwrap_err();
    dir.ok(&[
        "mcp-jack",
        "account",
        "update",
        "carol",
        "--allowed-clients",
        "",
    ]);

    let next = "second-password-0123456789".to_owned();
    dir.call(
        "account.set_password",
        &json!({ "name": "carol", "password": next }),
    );
    connect(proxy, target, "carol", &password).unwrap_err();
    connect(proxy, target, "carol", &next).unwrap();

    dir.ok(&["mcp-jack", "account", "add-init", "dave"]);
    let listed = dir.json(&["mcp-jack", "account", "list"]);
    let dave = listed["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "dave")
        .unwrap()
        .clone();
    assert_eq!(dave["password_set"], false, "{listed}");
    assert!(!listed.to_string().contains("argon2"), "{listed}");
    dir.ok(&["mcp-jack", "account", "remove", "dave"]);
    dir.refused(&["mcp-jack", "account", "remove", "dave"]);
    next
}

fn config_commands(dir: &Workdir, proxy: u16, target: u16, password: &str) {
    let main = dir.file("resocks5.main.ktav");
    let pattern = format!("[\":{target}$\"]");
    dir.ok(&["mcp-jack", "config", "set", "banned_patterns", &pattern]);
    let refused = connect(proxy, target, "carol", password).unwrap_err();
    assert!(refused.contains("403"), "{refused}");
    dir.ok(&["mcp-jack", "config", "set", "banned_patterns", "[]"]);
    connect(proxy, target, "carol", password).unwrap();
    assert!(fs::read_to_string(&main)
        .unwrap()
        .contains("## comment that must survive"));

    // Refused changes leave the file as it was.
    let before = fs::read_to_string(&main).unwrap();
    dir.refused(&["mcp-jack", "config", "set", "network.no_such_setting", "1"]);
    dir.refused(&["mcp-jack", "config", "set", "port", "not-a-port"]);
    dir.refused(&["mcp-jack", "config", "set", "banned_patterns", "[\"(\"]"]);
    dir.refused(&["mcp-jack", "config", "set", "mcp_jack.encryption", "none"]);
    fs::write(dir.file("broken.ktav"), "port: [").unwrap();
    dir.refused(&["mcp-jack", "config", "write", "main", "broken.ktav"]);
    assert_eq!(fs::read_to_string(&main).unwrap(), before);

    // Read, edit, write back.
    let text = dir.ok(&["mcp-jack", "config", "read", "main"]);
    let edited = text.replace("connect_timeout_sec: 10", "connect_timeout_sec: 11");
    assert_ne!(edited, text);
    fs::write(dir.file("edited.ktav"), edited).unwrap();
    dir.ok(&["mcp-jack", "config", "write", "main", "edited.ktav"]);
    let config = dir.json(&["mcp-jack", "config", "get"]);
    assert_eq!(config["network"]["connect_timeout_sec"], 11, "{config}");

    // A restart is refused for a broken file and for a lock-out.
    let good = fs::read_to_string(&main).unwrap();
    fs::write(&main, "port: [").unwrap();
    dir.refused(&["mcp-jack", "restart"]);
    fs::write(&main, &good).unwrap();
    dir.ok(&["mcp-jack", "config", "set", "mcp_jack.enabled", "false"]);
    let refused = dir.refused(&["mcp-jack", "restart"]);
    assert!(refused.contains("allow_lockout"), "{refused}");
    dir.ok(&["mcp-jack", "config", "set", "mcp_jack.enabled", "true"]);
}
