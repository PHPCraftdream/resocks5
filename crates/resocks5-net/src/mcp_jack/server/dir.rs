//! The private directory of a management server and the keys in it.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ::mcp_jack::encoding::{decode_b64url_fixed, encode_b64url, key_id};
use ::mcp_jack::server::native::{bootstrap_admin, NativeOptions};
use ::mcp_jack::server::state::{RegistryEntry, StateEdit, StateStore};
use ::mcp_jack::server::state_file::FileState;
use ::mcp_jack::user_key::{ClientSigningKey, ServerSigningKey};

use super::{io_error, unix_seconds, Encryption, ServerError};
use crate::mcp_jack::client::ClientConfig;

const SEED_FILE: &str = "server.seed";
const STATE_FILE: &str = "state.json";
const LOCK_FILE: &str = "dir.lock";
const SEED_LEN: usize = 32;
const CALL_TIMEOUT_MS: u64 = 30_000;

/// Writes a new private file; it must fail when the file exists.
pub type PrivateWriter = fn(&Path, &[u8]) -> io::Result<()>;

/// Mode `0600` on unix. On Windows the access list of the directory applies:
/// protect the directory, or give [`ServerDir::with_private_writer`] a writer
/// that sets one.
fn create_private_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

/// A directory that only its owner can enter (unix).
fn private_dir(path: &Path) -> Result<(), ServerError> {
    fs::create_dir_all(path).map_err(|e| io_error("create", path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| io_error("protect", path, e))?;
    }
    Ok(())
}

fn random_seed() -> Result<[u8; SEED_LEN], ServerError> {
    let mut seed = [0u8; SEED_LEN];
    getrandom::fill(&mut seed)
        .map_err(|_| ServerError::Io("the system random source failed".to_owned()))?;
    Ok(seed)
}

fn state_error(error: impl fmt::Display) -> ServerError {
    ServerError::State(error.to_string())
}

/// Exclusive ownership of a server directory; released when dropped, and by
/// the system if the process dies.
#[derive(Debug)]
pub struct DirLock {
    _file: File,
}

/// What [`ServerDir::init`] created.
#[non_exhaustive]
pub struct Initialized {
    /// Base64url public key that clients pin.
    pub server_public_key: String,
    /// Identifier of that key.
    pub server_kid: String,
    /// One-time code of the first administrator. A secret.
    pub invite_code: String,
}

impl fmt::Debug for Initialized {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Initialized")
            .field("server_kid", &self.server_kid)
            .finish_non_exhaustive()
    }
}

/// A registered client key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyInfo {
    /// Key identifier.
    pub kid: String,
    /// Registry name.
    pub name: String,
    /// Whether it may manage.
    pub admin: bool,
}

/// A client key to create with [`ServerDir::create_client`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NewClient {
    /// Registry name: 1-64 characters of `a-z`, `0-9`, `.`, `_`, `-`.
    pub name: String,
    /// Administrator or reader.
    pub admin: bool,
    /// Directory for `client.json` and the private key; neither file may exist.
    pub out: PathBuf,
    /// URL of the management server as the client reaches it.
    pub endpoint: String,
    /// The audience of the server.
    pub audience: String,
    /// The `enc1` setting of the server.
    pub encryption: Encryption,
}

impl NewClient {
    /// A reader key with an encrypted connection.
    pub fn new(
        name: impl Into<String>,
        out: impl Into<PathBuf>,
        endpoint: impl Into<String>,
        audience: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            admin: false,
            out: out.into(),
            endpoint: endpoint.into(),
            audience: audience.into(),
            encryption: Encryption::Required,
        }
    }
}

fn check_name(name: &str) -> Result<(), ServerError> {
    if ::mcp_jack::syntax::valid_name(name) {
        Ok(())
    } else {
        Err(ServerError::Options(
            "a key name is 1-64 characters of a-z, 0-9, '.', '_' and '-'".to_owned(),
        ))
    }
}

fn no_such_key(name: &str) -> ServerError {
    ServerError::State(format!("there is no key named {name:?}"))
}

fn name_taken(name: &str) -> ServerError {
    ServerError::State(format!("there is a key named {name:?} already"))
}

/// The private directory of one management server: its signing key, the
/// registry of client keys and the audit log.
///
/// A running [`ManagementServer`](super::ManagementServer) owns the directory;
/// the methods that change it take the same lock and fail with
/// [`ServerError::InUse`] meanwhile.
#[derive(Debug, Clone)]
pub struct ServerDir {
    path: PathBuf,
    write_private: PrivateWriter,
}

impl ServerDir {
    /// The directory at `path`; nothing is read yet.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            write_private: create_private_file,
        }
    }

    /// The host's writer of new private files (keys and client configs).
    #[must_use]
    pub fn with_private_writer(mut self, writer: PrivateWriter) -> Self {
        self.write_private = writer;
        self
    }

    /// The directory itself.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn state_path(&self) -> PathBuf {
        self.path.join(STATE_FILE)
    }

    /// Whether [`ServerDir::init`] or [`ServerDir::init_admin`] has run here.
    #[must_use]
    pub fn is_initialized(&self) -> bool {
        self.path.join(SEED_FILE).is_file() && self.state_path().is_file()
    }

    /// Takes the exclusive ownership, creating the directory if needed.
    pub fn lock(&self) -> Result<DirLock, ServerError> {
        private_dir(&self.path)?;
        let path = self.path.join(LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| io_error("open", &path, e))?;
        // Written out in full: newer std has an inherent `File::try_lock`.
        match fs4::FileExt::try_lock(&file) {
            Ok(()) => Ok(DirLock { _file: file }),
            Err(fs4::TryLockError::WouldBlock) => Err(ServerError::InUse(format!(
                "{} is in use by a running server or another command",
                self.path.display()
            ))),
            Err(fs4::TryLockError::Error(e)) => Err(io_error("lock", &path, e)),
        }
    }

    /// Creates the key and an empty registry. The caller holds the lock.
    fn create(&self) -> Result<(ServerSigningKey, FileState), ServerError> {
        let seed_path = self.path.join(SEED_FILE);
        if seed_path.exists() || self.state_path().exists() {
            return Err(ServerError::State(format!(
                "{} is already initialized",
                self.path.display()
            )));
        }
        let seed = random_seed()?;
        let key = ServerSigningKey::from_bytes(&seed);
        (self.write_private)(&seed_path, &seed).map_err(|e| io_error("write", &seed_path, e))?;
        let state = FileState::open(self.state_path()).map_err(state_error)?;
        // Writes the file, so that a later start finds a registry.
        state.update(&mut |_| Ok(())).map_err(state_error)?;
        Ok((key, state))
    }

    /// Creates the server key, the registry and an administrator invite valid
    /// for `invite_ttl`. Refuses a directory that already has either file.
    pub fn init(&self, invite_ttl: Duration) -> Result<Initialized, ServerError> {
        let _lock = self.lock()?;
        let (key, state) = self.create()?;
        let invite_code = invite_into(&state, invite_ttl)?;
        Ok(Initialized {
            server_public_key: encode_b64url(&key.public_key()),
            server_kid: key.kid().to_owned(),
            invite_code,
        })
    }

    /// Like [`ServerDir::init`], but with a ready administrator key in place
    /// of the invite. Returns the path of its `client.json`.
    pub fn init_admin(&self, admin: &NewClient) -> Result<PathBuf, ServerError> {
        check_name(&admin.name)?;
        let _lock = self.lock()?;
        let (_, state) = self.create()?;
        let admin = NewClient {
            admin: true,
            ..admin.clone()
        };
        self.add_client(&state, &admin)
    }

    pub(super) fn signing_key(&self) -> Result<ServerSigningKey, ServerError> {
        let path = self.path.join(SEED_FILE);
        let seed = fs::read(&path).map_err(|e| io_error("read", &path, e))?;
        ServerSigningKey::from_seed(&seed)
            .map_err(|_| ServerError::State(format!("{} is not a server key", path.display())))
    }

    /// The registry. A missing file is lost data, not an empty registry.
    pub(super) fn open_state(&self) -> Result<FileState, ServerError> {
        let path = self.state_path();
        if !path.is_file() {
            return Err(ServerError::State(format!(
                "{} is missing: initialize the directory or restore it from a backup",
                path.display()
            )));
        }
        FileState::open(path).map_err(state_error)
    }

    /// The public key clients pin and its identifier.
    pub fn server_public_key(&self) -> Result<(String, String), ServerError> {
        let key = self.signing_key()?;
        Ok((encode_b64url(&key.public_key()), key.kid().to_owned()))
    }

    /// The registered client keys. Safe to read while a server runs.
    pub fn keys(&self) -> Result<Vec<KeyInfo>, ServerError> {
        Ok(self
            .open_state()?
            .view()
            .keys
            .into_iter()
            .map(|key| KeyInfo {
                kid: key.kid,
                name: key.name,
                admin: key.admin,
            })
            .collect())
    }

    /// Registers a public key (unpadded base64url) under `name`.
    pub fn add_key(&self, name: &str, public_key: &str, admin: bool) -> Result<(), ServerError> {
        check_name(name)?;
        let bytes = decode_b64url_fixed(public_key, 32)
            .map_err(|_| ServerError::Options("the public key is not a key".to_owned()))?;
        ::mcp_jack::ed25519::validate_public_key(&bytes)
            .map_err(|_| ServerError::Options("the public key is not acceptable".to_owned()))?;
        let _lock = self.lock()?;
        register(&self.open_state()?, name, &bytes, admin)
    }

    /// Changes the role of the key `name`; returns the administrators left.
    pub fn set_admin(&self, name: &str, admin: bool) -> Result<usize, ServerError> {
        self.change_key(name, |edit, mut entry| {
            entry.admin = admin;
            edit.put_key(entry);
        })
    }

    /// Removes the key `name`; returns the administrators left.
    pub fn revoke(&self, name: &str) -> Result<usize, ServerError> {
        self.change_key(name, |edit, entry| {
            edit.remove_key(&entry.kid);
        })
    }

    fn change_key(
        &self,
        name: &str,
        change: impl Fn(&mut StateEdit, RegistryEntry),
    ) -> Result<usize, ServerError> {
        let _lock = self.lock()?;
        let state = self.open_state()?;
        let mut found = false;
        let mut admins = 0;
        state
            .update(&mut |edit| {
                if let Some(entry) = edit.key_by_name(name) {
                    found = true;
                    change(edit, entry);
                }
                admins = edit.keys().iter().filter(|key| key.admin).count();
                Ok(())
            })
            .map_err(state_error)?;
        if found {
            Ok(admins)
        } else {
            Err(no_such_key(name))
        }
    }

    /// A one-time administrator invite, for a key made on another machine.
    /// It also restores access when every administrator key is lost.
    pub fn invite(&self, ttl: Duration) -> Result<String, ServerError> {
        let _lock = self.lock()?;
        invite_into(&self.open_state()?, ttl)
    }

    /// Makes a key, registers it and writes `client.json` with the private
    /// key into [`NewClient::out`]. Returns the path of `client.json`.
    pub fn create_client(&self, client: &NewClient) -> Result<PathBuf, ServerError> {
        check_name(&client.name)?;
        let _lock = self.lock()?;
        let state = self.open_state()?;
        self.add_client(&state, client)
    }

    fn add_client(&self, state: &FileState, client: &NewClient) -> Result<PathBuf, ServerError> {
        if state.view().keys.iter().any(|key| key.name == client.name) {
            return Err(name_taken(&client.name));
        }
        let (server_public_key, server_kid) = self.server_public_key()?;
        let seed = random_seed()?;
        let key = ClientSigningKey::from_seed(&seed)
            .map_err(|e| ServerError::State(format!("client key: {e}")))?;

        private_dir(&client.out)?;
        // Client configs take absolute paths only.
        let out =
            std::path::absolute(&client.out).map_err(|e| io_error("resolve", &client.out, e))?;
        let (key_file, config) = (out.join("client.seed"), out.join("client.json"));
        let document = ClientConfig {
            version: 1,
            endpoint: client.endpoint.clone(),
            aud: client.audience.clone(),
            server_public_key,
            server_kid,
            key_file: key_file.clone(),
            key_format: "raw-seed".to_owned(),
            call_timeout_ms: CALL_TIMEOUT_MS,
            era: None,
            encryption: Some(client.encryption.as_str().to_owned()),
        };
        let mut text = serde_json::to_vec_pretty(&document).map_err(state_error)?;
        text.push(b'\n');
        for (path, data) in [(&key_file, &seed[..]), (&config, &text[..])] {
            (self.write_private)(path, data).map_err(|e| io_error("create", path, e))?;
        }
        register(state, &client.name, &key.public_key(), client.admin)?;
        Ok(config)
    }
}

fn register(
    state: &FileState,
    name: &str,
    public_key: &[u8],
    admin: bool,
) -> Result<(), ServerError> {
    let entry = RegistryEntry {
        kid: key_id(public_key),
        public_key: encode_b64url(public_key),
        name: name.to_owned(),
        admin,
        ..RegistryEntry::default()
    };
    let mut taken = false;
    state
        .update(&mut |edit| {
            taken = edit.key_by_name(name).is_some() || edit.key(&entry.kid).is_some();
            if !taken {
                edit.put_key(entry.clone());
            }
            Ok(())
        })
        .map_err(state_error)?;
    if taken {
        Err(name_taken(name))
    } else {
        Ok(())
    }
}

fn invite_into(state: &FileState, ttl: Duration) -> Result<String, ServerError> {
    bootstrap_admin(
        state,
        unix_seconds(),
        i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX),
        NativeOptions::default(),
    )
    .map_err(state_error)
}
