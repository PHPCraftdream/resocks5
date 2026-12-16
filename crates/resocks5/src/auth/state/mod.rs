use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{anyhow, Result};
use resocks5_net::secure_auth::{DecoyKey, DerivationLimiter, KdfParams, StoredUser};
use tokio::sync::Semaphore;

use crate::auth::secret::parse_secret;
use crate::config::{AuthConfig, User, UsersConfig};

mod claim;
mod password_cache;
mod store;

pub(crate) use claim::INIT_HASH;
pub use store::PeerStore;

#[cfg(test)]
mod tests;

// Publish the serialized and parsed forms under one write lock.
struct Account {
    user: User,
    secret: Option<Arc<StoredUser>>,
}

impl Account {
    fn new(user: User, path: &str) -> Self {
        let secret = if user.is_enabled {
            match Self::decode(&user.hash) {
                Ok(secret) => Some(secret),
                Err(reason) => {
                    eprintln!("{path}: user {:?}: {reason}", user.name);
                    None
                }
            }
        } else {
            None
        };
        Self { user, secret }
    }

    fn decode(hash: &str) -> Result<Arc<StoredUser>, String> {
        if hash == INIT_HASH {
            return Ok(Arc::new(StoredUser::Init));
        }
        parse_secret(hash)
            .map(|secret| Arc::new(StoredUser::Secret(secret)))
            .map_err(|e| {
                format!("stored hash unusable ({e}); reset it with `resocks5 users set-password`")
            })
    }
}

struct UserEntry {
    index: usize,
    enabled: bool,
    direct: bool,
    /// User `allowed_clients` rule compiled at startup (`None` = no
    /// restriction). Startup snapshot: no recompilation at runtime.
    allowed: Option<crate::config::AllowedClients>,
}

/// Server-side auth bundle, built once at startup and shared with each
/// connection-handling task via `Arc<AuthState>`: the users list as loaded
/// from disk, the policy flags, and the decoy key for unknown names. Each
/// connection authenticates through a [`PeerStore`] (`peer_store`), which
/// adds the user's `allowed_clients` rule for that peer.
///
/// Users are a startup snapshot: CLI password and policy changes require a
/// server restart. Only init enrollments update the stored secrets at runtime.
///
/// ## Init-on-first-login
///
/// A user whose `hash` is the literal string `"init"` is a placeholder: the
/// first client that authenticates as it enrolls its secret (sealed, see
/// `resocks5_net::secure_auth`), which is written into both the in-memory
/// state and `resocks5.users.ktav`; from then on it is a normal account.
/// Concurrent enrollments serialise on `claim_lock` (held across the
/// cross-process persist) and re-check the sentinel under it, so exactly one
/// wins; the losers are denied and log in normally afterwards. Persistence
/// runs on the blocking pool behind its own admission cap (`claim_slots`).
pub struct AuthState {
    /// `RwLock`: enrollment is the only writer, lookups read in parallel.
    /// Guards are held only briefly; persistence runs outside them.
    users: RwLock<Vec<Account>>,
    /// Serialises enrollments within this process, across the re-check,
    /// the persist and the publish. The cross-process `UsersFileLock`
    /// inside `persist_claim` serialises against other processes. A std
    /// Mutex is correct: it is held only inside `spawn_blocking`.
    claim_lock: Mutex<()>,
    entries: HashMap<String, UserEntry>,
    /// Admission cap for enrollment persistence: the permit is awaited
    /// asynchronously before the `spawn_blocking` and moves into it, so a
    /// pile-up of enrollments occupies at most two blocking threads, and a
    /// cancelled waiter none.
    claim_slots: Arc<Semaphore>,
    /// Mirrors `auth.allow_anonymous` from `resocks5.main.ktav`. When
    /// `true`, the server advertises SOCKS5 method `0x00` to clients
    /// (and serves HTTP without Proxy-Authorization); when `false`, only
    /// authenticated clients are accepted.
    pub allow_anonymous: bool,
    /// Mirrors `auth.secure_only` from `resocks5.main.ktav` — when
    /// `true`, only the secure method is offered (no clear text, no
    /// anonymous).
    pub secure_only: bool,
    /// Answers unknown, disabled and filtered names like a wrong password.
    decoy: DecoyKey,
    /// The cheapest derivation an enrollment may use.
    enrollment_floor: KdfParams,
    /// Path to `resocks5.users.ktav` (parameter so tests can point at a
    /// temp file). Used only by enrollment.
    users_path: String,
    /// Verified-credential cache for the clear-text login path: tags only
    /// (see `password_cache`), so no password or key is ever stored.
    password_cache: password_cache::PasswordCache,
    /// Caps the Argon2id derivations of cache misses: the SDK's process-wide
    /// server-side limiter in production, a private one per state in tests
    /// (so saturation tests never disturb a test running beside them).
    limiter: Arc<DerivationLimiter>,
    /// Test-only: real stored-user derivations issued by the clear-text path.
    #[cfg(test)]
    derive_counter: std::sync::atomic::AtomicU64,
}

impl AuthState {
    pub fn build(
        auth_cfg: &AuthConfig,
        users: &UsersConfig,
        users_path: impl Into<String>,
    ) -> Result<Self> {
        let users_path = users_path.into();
        let argon2 = auth_cfg.argon2.to_params().map_err(|e| anyhow!(e))?;
        let mut entries = HashMap::with_capacity(users.users.len());
        for (index, user) in users.users.iter().enumerate() {
            // Compile EVERY user's rule — including disabled users and
            // duplicate names: an invalid string must fail startup with a
            // clear error, not pretend the rule is absent. For duplicate
            // names, the first entry lands in `entries` (first wins) —
            // as before.
            let allowed = match &user.allowed_clients {
                Some(spec) => Some(crate::config::compile_allowed_clients(spec).map_err(|e| {
                    anyhow!(
                        "{users_path}: пользователь {:?}: allowed_clients: {e}",
                        user.name
                    )
                })?),
                None => None,
            };
            entries.entry(user.name.clone()).or_insert(UserEntry {
                index,
                enabled: user.is_enabled,
                direct: user.direct,
                allowed,
            });
        }
        let password_cache = password_cache::PasswordCache::generate()
            .map_err(|e| anyhow!("password cache master key: {e}"))?;
        Ok(Self {
            users: RwLock::new(
                users
                    .users
                    .iter()
                    .cloned()
                    .map(|user| Account::new(user, &users_path))
                    .collect(),
            ),
            claim_lock: Mutex::new(()),
            entries,
            claim_slots: Arc::new(Semaphore::new(2)),
            allow_anonymous: auth_cfg.allow_anonymous,
            secure_only: auth_cfg.secure_only,
            decoy: DecoyKey::generate_with(argon2).map_err(|e| anyhow!("decoy key: {e}"))?,
            enrollment_floor: argon2,
            users_path,
            password_cache,
            limiter: Arc::clone(resocks5_net::secure_auth::derivation_limiter()),
            #[cfg(test)]
            derive_counter: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Test-only: how many real stored-user derivations the clear-text path
    /// has issued.
    #[cfg(test)]
    pub(crate) fn derive_count(&self) -> u64 {
        self.derive_counter
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// True when no users are configured.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Current number of configured users (including any unclaimed
    /// `hash == "init"` placeholders).
    pub fn users_count(&self) -> usize {
        self.entries.len()
    }

    /// The secret store for one connection from `peer_ip`.
    pub fn peer_store(self: &Arc<Self>, peer_ip: Option<IpAddr>) -> PeerStore {
        PeerStore::new(Arc::clone(self), peer_ip)
    }

    /// The decoy key for unknown names.
    pub fn decoy(&self) -> &DecoyKey {
        &self.decoy
    }

    /// Per-user IP filter. `None` on a user does not restrict; an
    /// unknown or disabled name → `false` (the client gets the usual
    /// auth failure). An anonymous client (no credentials) never
    /// reaches here and obeys only the global rule.
    pub(crate) fn client_ip_allowed(&self, name: &str, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip else {
            // No address available — fail-closed.
            return false;
        };
        self.entries
            .get(name)
            .is_some_and(|u| u.enabled && u.allowed.as_ref().is_none_or(|r| r.matches(ip)))
    }

    /// Returns `true` when the named user exists, is enabled, and has
    /// `direct == true`. Returns `false` for missing, disabled, or
    /// pool-routed users.
    pub fn is_direct(&self, name: &str) -> bool {
        self.entries
            .get(name)
            .map(|u| u.enabled && u.direct)
            .unwrap_or(false)
    }

    /// What is stored for `name`: its secret, `Init` while unclaimed, or
    /// `None` for an unknown or disabled user or an unusable stored value
    /// (answered with the decoy).
    fn lookup_secret(&self, name: &str) -> Option<Arc<StoredUser>> {
        let entry = self.entries.get(name).filter(|u| u.enabled)?;
        let users = self.users.read().expect("users RwLock poisoned");
        users[entry.index].secret.clone()
    }

    fn publish_hash(&self, index: usize, hash: String) {
        let secret = Account::decode(&hash).ok();
        let mut users = self.users.write().expect("users RwLock poisoned");
        users[index].user.hash = hash;
        users[index].secret = secret;
    }
}
