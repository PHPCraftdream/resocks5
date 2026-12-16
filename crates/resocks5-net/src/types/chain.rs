//! Proxy-chain construction and identity keys.

use std::hash::{Hash, Hasher};
use std::sync::Arc;

use super::ProxyConfig;

impl ProxyConfig {
    pub(crate) fn same_account(&self, other: &Self) -> bool {
        self.port == other.port
            && self.protocol == other.protocol
            && self.gate_level == other.gate_level
            && self.host == other.host
            && self.user == other.user
            && self.password == other.password
    }

    pub(crate) fn same_route_node(&self, other: &Self) -> bool {
        self.same_account(other)
            && self.secure_only == other.secure_only
            && self.allow_cleartext == other.allow_cleartext
            && self.same_secure_auth(other)
    }

    fn same_secure_auth(&self, _other: &Self) -> bool {
        #[cfg(feature = "secure-auth")]
        match (&self.secure_auth, &_other.secure_auth) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a.same_credentials(b),
            (None, None) => true,
            _ => false,
        }
        #[cfg(not(feature = "secure-auth"))]
        true
    }

    /// Build a chain from outermost node to exit, discarding input gates.
    ///
    /// Returns `None` for an empty iterator; a single node has no gate.
    pub fn chain<I>(nodes: I) -> Option<Self>
    where
        I: IntoIterator<Item = Arc<ProxyConfig>>,
    {
        #[cfg(all(test, feature = "test-instrumentation"))]
        crate::perf::operation(|c| c.chain_builds += 1);
        let mut chain: Option<Arc<ProxyConfig>> = None;
        for node in nodes {
            #[cfg(all(test, feature = "test-instrumentation"))]
            crate::perf::operation(|c| {
                c.chain_nodes += 1;
                c.config_clones += 1;
            });
            let mut linked = (*node).clone();
            linked.gate = chain;
            chain = Some(Arc::new(linked));
        }
        chain.map(|chain| Arc::try_unwrap(chain).unwrap_or_else(|shared| (*shared).clone()))
    }

    /// Build a shared chain from outermost node to exit, discarding input gates.
    ///
    /// Same contract as [`Self::chain`], but the result stays in an `Arc`
    /// without the unwrap-and-rewrap round trip. Copy-on-write: the first
    /// node is reused as is (a refcount bump, no copy) when it carries no
    /// gate; a first node that carries a gate is copied once with the gate
    /// dropped; every later node is copied because its gate link changes.
    /// Returns `None` for an empty iterator.
    pub fn chain_arc<I>(nodes: I) -> Option<Arc<ProxyConfig>>
    where
        I: IntoIterator<Item = Arc<ProxyConfig>>,
    {
        #[cfg(all(test, feature = "test-instrumentation"))]
        crate::perf::operation(|c| c.chain_builds += 1);
        let mut chain: Option<Arc<ProxyConfig>> = None;
        for node in nodes {
            #[cfg(all(test, feature = "test-instrumentation"))]
            crate::perf::operation(|c| c.chain_nodes += 1);
            if chain.is_none() && node.gate.is_none() {
                // Copy-on-write: the first gate-less node is shared as is.
                chain = Some(node);
            } else {
                #[cfg(all(test, feature = "test-instrumentation"))]
                crate::perf::operation(|c| c.config_clones += 1);
                let mut linked = (*node).clone();
                linked.gate = chain.take();
                chain = Some(Arc::new(linked));
            }
        }
        chain
    }

    /// Borrow this chain's nodes, outermost first and exit last.
    pub fn chain_nodes(&self) -> Vec<&ProxyConfig> {
        self.nodes()
    }

    /// Return the number of nodes in this chain.
    pub fn chain_len(&self) -> usize {
        let mut len = 0;
        let mut current = Some(self);
        while let Some(node) = current {
            len += 1;
            current = node.gate.as_deref();
        }
        len
    }
}

/// Identity key for a proxy chain, compared by each node's host, port,
/// protocol, account, gate level, credentials and authentication policy.
/// Hashing uses the account subset; equality resolves policy collisions.
/// Chain length and node order are significant; derived `is_gate` is ignored.
/// Debug output reuses `ProxyConfig`'s credential-redacting formatter.
#[derive(Clone, Debug)]
pub struct ChainKey(Arc<ProxyConfig>);

impl ChainKey {
    /// Create a key rooted at the exit configuration.
    pub fn new(exit: Arc<ProxyConfig>) -> Self {
        Self(exit)
    }

    /// Key of one node on its own, without its gate link.
    ///
    /// A gate-less node is shared as is (refcount only); a node with a gate
    /// is copied once with the link dropped. Equal to the key of
    /// `ProxyConfig::chain([node])`, without that call's copies.
    pub fn singleton(node: &Arc<ProxyConfig>) -> Self {
        if node.gate.is_none() {
            return Self(Arc::clone(node));
        }
        #[cfg(all(test, feature = "test-instrumentation"))]
        crate::perf::operation(|c| c.config_clones += 1);
        let mut plain = (**node).clone();
        plain.gate = None;
        Self(Arc::new(plain))
    }

    /// Return the exit configuration.
    pub fn exit(&self) -> &Arc<ProxyConfig> {
        &self.0
    }
}

impl PartialEq for ChainKey {
    fn eq(&self, other: &Self) -> bool {
        let mut left = Some(self.0.as_ref());
        let mut right = Some(other.0.as_ref());
        loop {
            match (left, right) {
                (Some(a), Some(b)) => {
                    if !a.same_route_node(b) {
                        return false;
                    }
                    left = a.gate.as_deref();
                    right = b.gate.as_deref();
                }
                (None, None) => return true,
                _ => return false,
            }
        }
    }
}

impl Eq for ChainKey {}

impl Hash for ChainKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut nodes = [None; super::MAX_CHAIN_NODES];
        let mut len = 0;
        let mut current = Some(self.0.as_ref());
        while let Some(node) = current {
            if len == nodes.len() {
                // Over-long chains that failed validate are still valid keys.
                let nodes = self.0.nodes();
                nodes.len().hash(state);
                for node in nodes {
                    hash_node(node, state);
                }
                return;
            }
            nodes[len] = Some(node);
            len += 1;
            current = node.gate.as_deref();
        }
        len.hash(state);
        for node in nodes[..len].iter().rev().flatten() {
            hash_node(node, state);
        }
    }
}

fn hash_node<H: Hasher>(node: &ProxyConfig, state: &mut H) {
    #[cfg(all(test, feature = "test-instrumentation"))]
    crate::perf::operation(|c| c.hash_nodes += 1);
    (
        std::mem::discriminant(&node.protocol),
        &node.host,
        node.port,
        &node.user,
        &node.password,
        node.gate_level,
    )
        .hash(state);
}
