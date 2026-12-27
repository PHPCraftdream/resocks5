//! End to end over loopback with the real mcp-jack client.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ::mcp_jack::client::http_transport::HttpTransport;
use ::mcp_jack::client::signer::InMemorySigner;
use ::mcp_jack::client::{Client, ClientError as ProtocolClientError, Signer};
use ::mcp_jack::encoding::decode_b64url_fixed;
use serde_json::{json, Value};

use super::*;
use crate::rating::{QuarantinePolicy, RatingPolicy};
use crate::rotator::ProxyRotator;
use crate::types::ProxyConfig;

static NEXT: AtomicU32 = AtomicU32::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let id = NEXT.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("resocks5-net-mcp-jack-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const AUDIENCE: &str = "test-audience";

struct Running {
    url: String,
    encryption: Encryption,
    server_key: [u8; 32],
    invite: String,
    rotator: Arc<ProxyRotator>,
    dir: TempDir,
}

async fn start() -> Running {
    start_with(Encryption::Required).await
}

async fn start_with(encryption: Encryption) -> Running {
    let dir = TempDir::new();
    let server_dir = ServerDir::new(&dir.0);
    let init = server_dir.init(Duration::from_secs(900)).unwrap();
    let rotator = Arc::new(
        ProxyRotator::try_with_quarantine(
            vec![ProxyConfig::socks5("127.0.0.1", 9).with_auth("u", "secret-password")],
            RatingPolicy::default(),
            QuarantinePolicy::default(),
            16,
            Duration::from_secs(60),
        )
        .unwrap(),
    );
    let tools = upstream_tools(Arc::new(vec![("v4".to_owned(), Arc::clone(&rotator))]));
    let mut options = ServerOptions::new(AUDIENCE);
    options.encryption = encryption;
    let server = ManagementServer::bind("127.0.0.1:0", &server_dir, options, tools)
        .await
        .unwrap();
    let url = format!("http://{}/mcp-jack", server.local_addr().unwrap());
    tokio::spawn(server.serve(std::future::pending()));
    Running {
        url,
        encryption,
        server_key: decode_b64url_fixed(&init.server_public_key, 32)
            .unwrap()
            .try_into()
            .unwrap(),
        invite: init.invite_code,
        rotator,
        dir,
    }
}

fn client(running: &Running, signer: Arc<InMemorySigner>) -> Client {
    ::mcp_jack::client::RpcClientBuilder::new(
        running.url.clone(),
        AUDIENCE,
        signer,
        running.server_key,
        Arc::new(HttpTransport::new().unwrap()),
    )
    .encryption(running.encryption.protocol())
    .try_build()
    .unwrap()
}

/// The client SDK is blocking.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(work).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_administrator_manages_upstreams_and_a_reader_only_looks() {
    let running = Arc::new(start().await);
    let admin = Arc::new(InMemorySigner::generate().unwrap());
    let reader = Arc::new(InMemorySigner::generate().unwrap());

    let (r, a, rd) = (
        Arc::clone(&running),
        Arc::clone(&admin),
        Arc::clone(&reader),
    );
    blocking(move || {
        let admin_client = client(&r, Arc::clone(&a));
        admin_client.enroll(&r.invite, "root", a.as_ref()).unwrap();
        admin_client
            .admin_user_create(&::mcp_jack::client::UserCreateParams {
                name: "viewer".to_owned(),
                public_key: ::mcp_jack::encoding::encode_b64url(&rd.public_key()),
                admin: None,
                not_before: None,
                not_after: None,
            })
            .unwrap();

        let listed: Value = admin_client.call_tool("upstream.list", None).unwrap();
        assert_eq!(listed["upstreams"][0]["state"], "alive");
        assert_eq!(listed["upstreams"][0]["user"], "u");
        assert!(!listed.to_string().contains("secret-password"));

        let target = json!({ "host": "127.0.0.1", "port": 9 });
        let done: Value = admin_client
            .call_tool("upstream.quarantine", Some(&target))
            .unwrap();
        assert_eq!(done["quarantined"], 1);

        let viewer = client(&r, rd);
        let seen: Value = viewer.call_tool("upstream.list", None).unwrap();
        assert_eq!(seen["upstreams"][0]["state"], "quarantined");
        let refused = viewer.call_tool_raw("upstream.release", Some(&target));
        assert!(
            matches!(refused, Err(ProtocolClientError::Tool(_))),
            "{refused:?}"
        );
        let names = viewer.call("tools/list", None).unwrap();
        assert!(names.to_string().contains("upstream.list"));
        assert!(!names.to_string().contains("upstream.release"));
    })
    .await;

    let proxy = Arc::clone(&running.rotator.all_proxies()[0]);
    assert!(running.rotator.is_quarantined(&proxy));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unregistered_key_gets_nothing() {
    let running = Arc::new(start().await);
    let stranger = Arc::new(InMemorySigner::generate().unwrap());
    let r = Arc::clone(&running);
    blocking(move || {
        let outcome = client(&r, stranger).call_tool_raw("upstream.list", None);
        assert!(outcome.is_err(), "{outcome:?}");
    })
    .await;
}

/// A rotator without quarantine must not report a quarantine that never happened.
#[test]
fn quarantine_without_a_policy_is_an_error() {
    let rotator = Arc::new(ProxyRotator::new(vec![ProxyConfig::socks5("127.0.0.1", 9)]));
    let set = upstream_tools(Arc::new(vec![("v4".to_owned(), Arc::clone(&rotator))]));
    let admin = Caller::new("k", "n", true);
    let target = json!({ "host": "127.0.0.1", "port": 9 });
    let outcome = set.call(&admin, "upstream.quarantine", &target).unwrap();
    assert!(
        matches!(&outcome, Err(ToolError::Failed(why)) if why.contains("disabled")),
        "{outcome:?}"
    );
}

#[test]
fn init_refuses_to_overwrite() {
    let dir = TempDir::new();
    let server_dir = ServerDir::new(&dir.0);
    server_dir.init(Duration::from_secs(60)).unwrap();
    assert!(server_dir.is_initialized());
    assert!(matches!(
        server_dir.init(Duration::from_secs(60)),
        Err(ServerError::State(_))
    ));
}

#[test]
fn tools_are_admin_only_unless_said_otherwise() {
    let tool = Tool::new("x", "y", |_, _| Ok(Value::Null));
    assert!(tool.is_admin_only());
    let set = ToolSet::new().with(tool);
    let reader = Caller::new("k", "n", false);
    let outcome = set.call(&reader, "x", &json!({})).unwrap();
    assert!(matches!(outcome, Err(ToolError::Failed(_))));
    assert!(set.listing(&reader).is_empty());
}

/// `initialize`, `ping`, unknown methods and tools, and the audit log.
#[tokio::test(flavor = "multi_thread")]
async fn the_protocol_surface_answers_and_admin_calls_are_audited() {
    let running = Arc::new(start_with(Encryption::Off).await);
    let admin = Arc::new(InMemorySigner::generate().unwrap());
    let r = Arc::clone(&running);
    blocking(move || {
        let client = client(&r, Arc::clone(&admin));
        client.enroll(&r.invite, "root", admin.as_ref()).unwrap();
        let hello = client.call("initialize", None).unwrap();
        assert!(hello["capabilities"]["tools"].is_object(), "{hello}");
        assert_eq!(client.call("ping", None).unwrap(), json!({}));
        assert!(client.call("resources/list", None).is_err());
        assert!(client.call_tool_raw("upstream.nothing", None).is_err());
        let missing = client.call_tool_raw("upstream.release", Some(&json!({ "port": 9 })));
        assert!(
            matches!(missing, Err(ProtocolClientError::Tool(_))),
            "{missing:?}"
        );
        let listed: Value = client.call_tool("upstream.list", None).unwrap();
        assert_eq!(listed["upstreams"].as_array().unwrap().len(), 1);
    })
    .await;

    let audit = std::fs::read_to_string(running.dir.0.join("audit.jsonl")).unwrap();
    let lines: Vec<Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let of = |tool: &str| lines.iter().find(|line| line["tool"] == tool);
    assert_eq!(of("jack.enroll").unwrap()["outcome"], "success", "{audit}");
    let release = of("upstream.release").unwrap();
    assert_eq!(release["outcome"], "failure", "{audit}");
    assert_eq!(release["actor_name"], "root", "{audit}");
    // Reading is not audited.
    assert!(of("upstream.list").is_none(), "{audit}");
}

fn new_client(dir: &TempDir, name: &str, url: &str) -> NewClient {
    NewClient::new(name, dir.0.join("clients").join(name), url, AUDIENCE)
}

#[test]
fn keys_are_added_changed_and_revoked() {
    let dir = TempDir::new();
    let server_dir = ServerDir::new(&dir.0);
    let admin = new_client(&dir, "admin", "http://127.0.0.1:1/mcp-jack");
    let config = server_dir.init_admin(&admin).unwrap();
    assert!(config.is_file());
    assert!(server_dir.init_admin(&admin).is_err());

    let reader = new_client(&dir, "reader", "http://127.0.0.1:1/mcp-jack");
    server_dir.create_client(&reader).unwrap();
    assert!(server_dir.create_client(&reader).is_err(), "name taken");
    assert!(matches!(
        server_dir.create_client(&new_client(&dir, "Bad Name", "u")),
        Err(ServerError::Options(_))
    ));

    let keys = server_dir.keys().unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().any(|k| k.name == "admin" && k.admin));
    assert!(keys.iter().any(|k| k.name == "reader" && !k.admin));

    assert_eq!(server_dir.set_admin("reader", true).unwrap(), 2);
    assert_eq!(server_dir.revoke("admin").unwrap(), 1);
    assert!(server_dir.revoke("admin").is_err());
    assert_eq!(
        server_dir.invite(Duration::from_secs(60)).unwrap().len(),
        43
    );
}

#[test]
fn one_owner_at_a_time() {
    let dir = TempDir::new();
    let server_dir = ServerDir::new(&dir.0);
    server_dir.init(Duration::from_secs(60)).unwrap();
    let held = server_dir.lock().unwrap();
    assert!(matches!(
        server_dir.invite(Duration::from_secs(60)),
        Err(ServerError::InUse(_))
    ));
    // Reading needs no ownership.
    assert!(server_dir.keys().unwrap().is_empty());
    drop(held);
    server_dir.invite(Duration::from_secs(60)).unwrap();
}

#[test]
fn encryption_names_round_trip() {
    for mode in [Encryption::Required, Encryption::Optional, Encryption::Off] {
        assert_eq!(Encryption::parse(mode.as_str()), Some(mode));
    }
    assert_eq!(Encryption::parse("none"), None);
    assert_eq!(Encryption::default(), Encryption::Required);
}

/// Records what the lifecycle tools asked for.
#[cfg(feature = "mcp-jack-client")]
struct Host {
    stopped: std::sync::mpsc::Sender<&'static str>,
}

#[cfg(feature = "mcp-jack-client")]
impl Lifecycle for Host {
    fn status(&self) -> Result<Value, ToolError> {
        Ok(json!({ "up": true }))
    }
    fn reload(&self) -> Result<Value, ToolError> {
        Err(ToolError::Failed("nothing to reload".to_owned()))
    }
    fn restart(&self, _: &Value) -> Result<Deferred, ToolError> {
        let stopped = self.stopped.clone();
        Ok(Deferred::new(json!({ "restarting": true }), move || {
            let _ = stopped.send("restart");
        }))
    }
    fn shutdown(&self) -> Result<Deferred, ToolError> {
        let stopped = self.stopped.clone();
        Ok(Deferred::new(json!({ "stopping": true }), move || {
            let _ = stopped.send("shutdown");
        }))
    }
}

/// The client of the SDK against a server of the SDK, over a written config.
#[cfg(feature = "mcp-jack-client")]
#[tokio::test(flavor = "multi_thread")]
async fn the_management_client_drives_the_lifecycle_tools() {
    let dir = TempDir::new();
    let server_dir = ServerDir::new(&dir.0);
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let url = format!("http://{address}/mcp-jack");
    let admin = server_dir
        .init_admin(&new_client(&dir, "admin", &url))
        .unwrap();
    let reader = server_dir
        .create_client(&new_client(&dir, "reader", &url))
        .unwrap();

    let (stopped, events) = std::sync::mpsc::channel();
    let tools = lifecycle_tools(Arc::new(Host { stopped }));
    let server = ManagementServer::bind(&address, &server_dir, ServerOptions::new(AUDIENCE), tools)
        .await
        .unwrap();
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(server.serve(async {
        let _ = stopping.await;
    }));
    // The running server owns the directory.
    assert!(matches!(
        server_dir.revoke("reader"),
        Err(ServerError::InUse(_))
    ));

    blocking(move || {
        let admin = ManagementClient::open(&admin).unwrap();
        let reader = ManagementClient::open(&reader).unwrap();
        assert_eq!(
            reader.call("server.status", &json!({})).unwrap()["up"],
            true
        );
        let refused = reader.call("server.shutdown", &json!({}));
        assert!(matches!(refused, Err(ClientError::Call(_))), "{refused:?}");
        assert!(admin.call("server.reload", &json!({})).is_err());
        assert_eq!(
            admin.call("server.restart", &json!({})).unwrap()["restarting"],
            true
        );
        // The action runs after the answer has left.
        let ran = events.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(ran, "restart");
        assert!(events.try_recv().is_err(), "a refused call must not act");
    })
    .await;

    stop.send(()).unwrap();
    serving.await.unwrap();
    server_dir.revoke("reader").unwrap();
}
