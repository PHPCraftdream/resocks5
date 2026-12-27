use std::fmt;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ::mcp_jack::error::JackError;
use ::mcp_jack::server::audit::{AuditEvent, AuditSink};
use ::mcp_jack::server::http::{HandlerBuilder, JackLayer};
use ::mcp_jack::server::native::{Native, NativeOptions};
use ::mcp_jack::server::verify::VerifierBuilder;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tower::Layer as _;

use super::tools::{Caller, ToolSet};
use endpoint::{answer, Context};

mod dir;
mod endpoint;

pub use dir::{DirLock, Initialized, KeyInfo, NewClient, PrivateWriter, ServerDir};

const AUDIT_FILE: &str = "audit.jsonl";
/// How long [`ManagementServer::bind`] waits for a predecessor to let go.
const LOCK_ATTEMPTS: u32 = 20;

/// The `enc1` setting of a server and of its clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Encryption {
    /// Nothing but the exempt calls goes unencrypted.
    #[default]
    Required,
    /// Encrypted when the other side asks for it.
    Optional,
    /// Never encrypted: loopback or TLS only.
    Off,
}

impl Encryption {
    /// The spelling of client configs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Optional => "optional",
            Self::Off => "off",
        }
    }

    /// The reverse of [`Encryption::as_str`].
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        [Self::Required, Self::Optional, Self::Off]
            .into_iter()
            .find(|mode| mode.as_str() == text)
    }

    pub(super) fn protocol(self) -> ::mcp_jack::encryption::Encryption {
        use ::mcp_jack::encryption::Encryption as Protocol;
        match self {
            Self::Required => Protocol::Required,
            Self::Optional => Protocol::Optional,
            Self::Off => Protocol::Off,
        }
    }
}

/// Why the management server could not be set up.
#[derive(Debug)]
#[non_exhaustive]
pub enum ServerError {
    /// A file of the server directory or the socket failed.
    Io(String),
    /// The server directory holds no usable key or registry, or already does.
    State(String),
    /// An option is not acceptable.
    Options(String),
    /// A running server or another command owns the directory.
    InUse(String),
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Self::Io(why) | Self::State(why) | Self::Options(why) | Self::InUse(why)) = self;
        f.write_str(why)
    }
}

impl std::error::Error for ServerError {}

fn io_error(what: &str, path: &Path, error: impl fmt::Display) -> ServerError {
    ServerError::Io(format!("{what} {}: {error}", path.display()))
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// One JSON line per audited call: the protocol tools and the host's own.
pub(super) struct AuditLog {
    file: Mutex<File>,
}

impl AuditLog {
    fn open(path: &Path) -> Result<Self, ServerError> {
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(path).map_err(|e| io_error("open", path, e))?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    fn line(&self, line: &str) -> io::Result<()> {
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        writeln!(file, "{line}")
    }

    pub(super) fn tool_call(&self, caller: &Caller, tool: &str, succeeded: bool) {
        let line = json!({
            "time": unix_seconds(),
            "tool": tool,
            "outcome": if succeeded { "success" } else { "failure" },
            "actor_kid": caller.kid,
            "actor_name": caller.name,
        });
        // The call has already happened; a failed log line cannot undo it.
        let _ = self.line(&line.to_string());
    }
}

impl AuditSink for AuditLog {
    fn record(&self, event: AuditEvent) -> Result<(), JackError> {
        let line = serde_json::to_string(&event)
            .map_err(|_| JackError::new(500, "internal", "audit encoding failed"))?;
        self.line(&line)
            .map_err(|_| JackError::new(500, "internal", "audit write failed"))
    }
}

/// Settings of [`ManagementServer`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ServerOptions {
    /// Audience that clients sign; not derived from the `Host` header.
    pub audience: String,
    /// `enc1` setting. [`Encryption::Required`] (the default) keeps bodies
    /// private without TLS; with `Off` or `Optional` put TLS in front for
    /// anything but loopback.
    pub encryption: Encryption,
    /// Simultaneous connections; further ones wait.
    pub max_connections: usize,
    /// Bound on one connection, which serves one request.
    pub request_timeout: Duration,
    /// Name and version answered to `initialize`.
    pub server_name: String,
    /// See [`ServerOptions::server_name`].
    pub server_version: String,
}

impl ServerOptions {
    /// The defaults for the given audience.
    #[must_use]
    pub fn new(audience: impl Into<String>) -> Self {
        Self {
            audience: audience.into(),
            encryption: Encryption::Required,
            max_connections: 32,
            request_timeout: Duration::from_secs(60),
            server_name: env!("CARGO_PKG_NAME").to_owned(),
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// The lock of `dir`, waiting a moment for a server that is just closing.
async fn owned(dir: &ServerDir) -> Result<DirLock, ServerError> {
    let mut attempt = 0;
    loop {
        match dir.lock() {
            Err(ServerError::InUse(_)) if attempt < LOCK_ATTEMPTS => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            outcome => return outcome,
        }
    }
}

/// A bound mcp-jack server: every request is signed by a registered key,
/// every answer by the server key. The `jack.*` tools (enrollment, users,
/// invites) come with the protocol; the rest is the given [`ToolSet`].
pub struct ManagementServer {
    listener: TcpListener,
    layer: JackLayer,
    /// Held while serving: the registry lives in this process's memory.
    lock: DirLock,
    context: Arc<Context>,
    max_connections: usize,
    request_timeout: Duration,
}

impl fmt::Debug for ManagementServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagementServer")
            .field("listener", &self.listener)
            .finish_non_exhaustive()
    }
}

impl ManagementServer {
    /// Reads the key and the registry of an initialized `dir` and binds
    /// `address`.
    pub async fn bind(
        address: &str,
        dir: &ServerDir,
        options: ServerOptions,
        tools: ToolSet,
    ) -> Result<Self, ServerError> {
        if options.max_connections == 0 {
            return Err(ServerError::Options(
                "max_connections must be at least 1".to_owned(),
            ));
        }
        if !dir.is_initialized() {
            return Err(ServerError::State(format!(
                "{} is not initialized",
                dir.path().display()
            )));
        }
        let lock = owned(dir).await?;
        let key = dir.signing_key()?;
        let state = Arc::new(dir.open_state()?);
        let audit = Arc::new(AuditLog::open(&dir.path().join(AUDIT_FILE))?);
        let verifier = VerifierBuilder::new(options.audience, state)
            .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))))
            .audit(Some(Arc::clone(&audit) as Arc<dyn AuditSink>))
            .try_build()
            .map_err(|e| ServerError::Options(e.to_string()))?;
        let layer = HandlerBuilder::new(Arc::new(verifier), key)
            .encryption(options.encryption.protocol())
            .build();
        let listener = TcpListener::bind(address)
            .await
            .map_err(|e| ServerError::Io(format!("bind {address}: {e}")))?;
        Ok(Self {
            listener,
            layer,
            lock,
            context: Arc::new(Context {
                tools,
                audit,
                name: options.server_name,
                version: options.server_version,
            }),
            max_connections: options.max_connections,
            request_timeout: options.request_timeout,
        })
    }

    /// The bound address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Serves until `shutdown` resolves. Requests already being answered are
    /// left to finish on the runtime.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) {
        let _lock = self.lock;
        let context = self.context;
        let service = self.layer.layer(tower::service_fn(move |request| {
            answer(Arc::clone(&context), request)
        }));
        let connections = Arc::new(Semaphore::new(self.max_connections));
        let timeout = self.request_timeout;
        tokio::pin!(shutdown);
        loop {
            let accepted = tokio::select! {
                () = &mut shutdown => break,
                accepted = async {
                    let permit = Arc::clone(&connections).acquire_owned().await;
                    (permit, self.listener.accept().await)
                } => accepted,
            };
            let (Ok(permit), Ok((stream, _))) = accepted else {
                // A transient accept error must not end management access.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let service = TowerToHyperService::new(service.clone());
            tokio::spawn(async move {
                let mut http = http1::Builder::new();
                http.timer(TokioTimer::new()).keep_alive(false);
                let connection = http.serve_connection(TokioIo::new(stream), service);
                let _ = tokio::time::timeout(timeout, connection).await;
                drop(permit);
            });
        }
    }
}
