//! Everything a client connection is served with, built from the three config
//! files. A reload builds a new [`Routes`] and swaps it in: new connections
//! see it, tunnels already open keep the one they started with.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use regex::RegexSet;
use tokio::sync::{watch, Semaphore};
use tokio_rustls::TlsConnector;

use crate::auth::AuthState;
use crate::config::{AllowedClients, Configs, NetworkConfig, TlsFragmentConfig};
use crate::server::bootstrap::startup::{
    directly_dialed_rotators, group_gate_levels, has_usable_route, parse_proxy_list,
    partition_proxy_groups, secure_only_conflict, should_bail_no_upstreams, validate_admission,
    validate_allowed_clients, validate_cross_group_auth,
};
use crate::server::health::HealthGroup;
use resocks5_net::chain::GateLevels;
use resocks5_net::rotator::ProxyRotator;
use resocks5_net::types::{ProxyConfig, ProxyProtocol};

static WITHOUT_ROUTES: AtomicBool = AtomicBool::new(false);

/// Lets this process serve before any upstream is configured, as a server
/// started by `resocks5 start` does: it can then be configured online.
pub fn serve_without_routes() {
    WITHOUT_ROUTES.store(true, Ordering::Relaxed);
}

pub struct Routes {
    pub auth: Arc<AuthState>,
    pub allowed_clients: Arc<AllowedClients>,
    pub banned: Arc<RegexSet>,
    pub gates: Arc<GateLevels>,
    pub v6: Option<Arc<ProxyRotator>>,
    pub v4: Option<Arc<ProxyRotator>>,
    pub frag: Arc<TlsFragmentConfig>,
    pub network: Arc<NetworkConfig>,
    pub tls: Option<Arc<TlsConnector>>,
}

impl Routes {
    /// Validates the configs and builds the routes. Nothing is bound, dialed
    /// or written, so it also checks a changed config before it is applied.
    pub fn build(configs: &Configs) -> Result<Self> {
        let cfg_main = &configs.main;

        // Global rule + user rules — ONE validation point.
        let (allowed_clients, auth) = validate_allowed_clients(cfg_main, &configs.users)?;

        // The secure_only conflict is printed first so it is not masked by
        // the admission bail.
        if secure_only_conflict(&auth) {
            println!(
                "warning: auth.secure_only is true — auth.allow_anonymous is ignored \
                 (no anonymous access is served)"
            );
        }
        validate_admission(&auth)?;

        // One DFA for all banned patterns: a single pass per connection.
        let banned = Arc::new(RegexSet::new(&cfg_main.banned_patterns).with_context(|| {
            format!(
                "invalid regex in banned_patterns of `{}`",
                crate::config::MAIN_PATH
            )
        })?);
        cfg_main.network.validate().map_err(|e| {
            anyhow::anyhow!(
                "invalid `{}` (network section): {e}",
                crate::config::MAIN_PATH
            )
        })?;

        let secure_only = cfg_main.upstream_auth.secure_only;
        let pl = &configs.proxy_list;
        let parse = |lists: [(&str, &[String], ProxyProtocol); 3]| -> Vec<ProxyConfig> {
            lists
                .into_iter()
                .flat_map(|(name, list, protocol)| {
                    parse_proxy_list(name, list, protocol, secure_only)
                })
                .collect()
        };
        let all_v6 = parse([
            ("socks5_v6", &pl.socks5_v6, ProxyProtocol::Socks5),
            ("http_v6", &pl.http_v6, ProxyProtocol::Http),
            ("https_v6", &pl.https_v6, ProxyProtocol::Https),
        ]);
        let all_v4 = parse([
            ("socks5_v4", &pl.socks5_v4, ProxyProtocol::Socks5),
            ("http_v4", &pl.http_v4, ProxyProtocol::Http),
            ("https_v4", &pl.https_v4, ProxyProtocol::Https),
        ]);
        let (v6_proxies, v4_proxies, gate_proxies) = partition_proxy_groups(all_v6, all_v4);
        validate_cross_group_auth(&v6_proxies, &v4_proxies)?;
        let gate_groups = group_gate_levels(gate_proxies);

        let rating_policy = rating_policy(&cfg_main.network);
        // A probe owns its slot long enough to finish one full upstream
        // attempt: one TCP connect plus one handshake per gate level plus the
        // final handshake to the tested node, so a probe never outlives its
        // lease. The settlement side fences on the same helper.
        let probe_lease = crate::server::connect::establish_connection::probe_lease(
            Duration::from_secs(cfg_main.network.connect_timeout_sec),
            Duration::from_secs(cfg_main.network.handshake_timeout_sec),
            gate_groups.len(),
        );
        let quarantine_policy = resocks5_net::rating::QuarantinePolicy::default()
            .with_threshold(cfg_main.network.quarantine_threshold)
            .with_initial(Duration::from_secs(cfg_main.network.quarantine_initial_sec))
            .with_max(Duration::from_secs(cfg_main.network.quarantine_max_sec))
            .with_probe_lease(probe_lease);
        // The rotator constructor validates the rating and quarantine
        // policies itself; an invalid `network` section surfaces here.
        let new_rotator = |proxies| {
            ProxyRotator::try_with_quarantine(
                proxies,
                rating_policy,
                quarantine_policy,
                resocks5_net::rotator::DEFAULT_STICKY_CACHE_MAX_ENTRIES,
                resocks5_net::rotator::DEFAULT_STICKY_CACHE_TTL,
            )
            .map(Arc::new)
            .map_err(|e| {
                anyhow::anyhow!(
                    "invalid sand rating or quarantine configuration in `{}` (network section): {e}",
                    crate::config::MAIN_PATH
                )
            })
        };
        let exits = |proxies: Vec<ProxyConfig>| {
            (!proxies.is_empty())
                .then(|| new_rotator(proxies))
                .transpose()
        };

        let v6 = exits(v6_proxies)?;
        // Ranks come from a map (unique by construction); `try_new` enforces
        // the invariant in release builds too.
        let gates = Arc::new(
            GateLevels::try_new(
                gate_groups
                    .into_iter()
                    .map(|(rank, proxies)| Ok((rank, new_rotator(proxies)?)))
                    .collect::<Result<Vec<_>>>()?,
            )
            .map_err(|e| anyhow::anyhow!("invalid gate levels: {e}"))?,
        );
        let v4 = exits(v4_proxies)?;

        let no_usable_route = !has_usable_route(v4.is_some(), v6.is_some());
        let background = WITHOUT_ROUTES.load(Ordering::Relaxed);
        if !background && should_bail_no_upstreams(no_usable_route, &configs.users) {
            anyhow::bail!(
                "no upstream proxies configured.\n\
                 \n\
                 Add SOCKS5 entries to `{}` under `socks5_v4: [...]` or\n\
                 `socks5_v6: [...]`. Proxy lines may start with `*` repeated N times to set\n\
                 gate level N; highest levels are outermost and dialed first.\n\
                 \n\
                 Example:\n\
                     socks5_v4: [\n\
                         alice:s3cret@1.2.3.4:1080\n\
                     ]\n\
                 \n\
                 Run `resocks5 --help` for the full configuration overview.",
                crate::config::PROXY_LIST_PATH
            );
        }
        if no_usable_route {
            println!(
                "note: no upstream proxies configured — only direct users \
                 will be able to connect through this server"
            );
        }

        let has_https = !pl.https_v4.is_empty() || !pl.https_v6.is_empty();
        Ok(Self {
            auth,
            allowed_clients,
            banned,
            gates,
            v6,
            v4,
            frag: Arc::new(cfg_main.tls_fragment.clone()),
            network: Arc::new(cfg_main.network.clone()),
            tls: has_https.then(|| Arc::new(resocks5_net::connect::make_tls_connector())),
        })
    }

    /// Every rotator with its routing group name: gate levels, `v6`, `v4`.
    pub fn groups(&self) -> Vec<(String, Arc<ProxyRotator>)> {
        let mut groups: Vec<_> = self
            .gates
            .iter()
            .map(|(rank, rotator)| (format!("gate{rank}"), Arc::clone(rotator)))
            .collect();
        for (name, rotator) in [("v6", &self.v6), ("v4", &self.v4)] {
            if let Some(rotator) = rotator {
                groups.push((name.to_owned(), Arc::clone(rotator)));
            }
        }
        groups
    }

    pub fn health_groups(&self) -> Vec<HealthGroup> {
        self.groups()
            .into_iter()
            .map(|(name, rotator)| HealthGroup { name, rotator })
            .collect()
    }

    /// Rotators the dial path reaches on its own: the outermost gate and the
    /// exits.
    pub fn direct_rotators(&self) -> Vec<Arc<ProxyRotator>> {
        directly_dialed_rotators(&self.gates, &[self.v6.clone(), self.v4.clone()])
    }

    pub fn print_upstreams(&self) {
        for (title, rotator) in [("proxies v4:", &self.v4), ("proxies v6:", &self.v6)] {
            println!("{title}");
            for p in rotator.iter().flat_map(|r| r.all_proxies()) {
                println!("{:?}://{}:{}", p.protocol, p.host, p.port);
            }
            println!();
        }
        println!("gates:");
        let mut levels: Vec<_> = self.gates.iter().collect();
        levels.sort_by_key(|(rank, _)| std::cmp::Reverse(*rank));
        for (rank, rotator) in levels {
            println!("gates level {rank}:");
            for proxy in rotator.all_proxies() {
                println!(
                    "{:?}://{}:{} - {}",
                    proxy.protocol,
                    proxy.host,
                    proxy.port,
                    crate::server::connect::print_cfg::family_label(&proxy.host)
                );
            }
        }
    }
}

pub fn rating_policy(network: &NetworkConfig) -> resocks5_net::rating::RatingPolicy {
    resocks5_net::rating::RatingPolicy {
        half_life_sec: network.sand_half_life_sec,
        fail_penalty: network.sand_fail_penalty,
        sand_max: network.sand_max,
        min_weight: network.sand_min_weight,
        success_factor: network.sand_success_factor,
    }
}

/// The routes in use.
pub struct Live {
    current: RwLock<Arc<Routes>>,
}

impl Live {
    pub fn new(routes: Routes) -> Self {
        Self {
            current: RwLock::new(Arc::new(routes)),
        }
    }

    pub fn load(&self) -> Arc<Routes> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Puts `routes` into use and returns the previous ones.
    pub fn swap(&self, routes: Routes) -> Arc<Routes> {
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut current, Arc::new(routes))
    }
}

/// How the accept loop is asked to end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerExit {
    Stop {
        drop_connections: bool,
    },
    /// Read every config again and serve anew in the same process.
    Restart {
        drop_connections: bool,
    },
}

/// Cuts every open tunnel of the process, those kept over restarts included.
pub type Cut = watch::Sender<()>;

/// Lets a management request stop or restart the server.
pub struct Control {
    exit: watch::Sender<Option<ServerExit>>,
    cut: Arc<Cut>,
}

impl Control {
    pub fn new(cut: Arc<Cut>) -> Self {
        Self {
            exit: watch::Sender::new(None),
            cut,
        }
    }

    /// Subscribed to by each connection when it is accepted.
    pub fn cut_signal(&self) -> watch::Receiver<()> {
        self.cut.subscribe()
    }

    pub fn request(&self, exit: ServerExit) {
        if let ServerExit::Restart {
            drop_connections: true,
        }
        | ServerExit::Stop {
            drop_connections: true,
        } = exit
        {
            self.cut.send_replace(());
        }
        self.exit.send_replace(Some(exit));
    }

    /// Resolves once [`Control::request`] was called.
    pub async fn requested(&self) -> ServerExit {
        let mut exit = self.exit.subscribe();
        loop {
            if let Some(exit) = *exit.borrow_and_update() {
                return exit;
            }
            if exit.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// Admission limits of one server run; a reload keeps them.
pub struct Limits {
    pub started: Instant,
    pub clients: Arc<Semaphore>,
    pub direct: Arc<Semaphore>,
    pub max_clients: usize,
    pub max_direct: usize,
}

impl Limits {
    pub fn new(network: &NetworkConfig) -> Self {
        Self {
            started: Instant::now(),
            clients: Arc::new(Semaphore::new(network.max_concurrent_clients)),
            direct: Arc::new(Semaphore::new(network.max_concurrent_direct)),
            max_clients: network.max_concurrent_clients,
            max_direct: network.max_concurrent_direct,
        }
    }
}
