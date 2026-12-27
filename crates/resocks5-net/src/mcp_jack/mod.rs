//! Online management over the [mcp-jack](https://crates.io/crates/mcp-jack)
//! protocol (feature `mcp-jack`).
//!
//! mcp-jack is **not** MCP: it wraps JSON-RPC tool calls in Ed25519-signed
//! requests and responses, so a plain MCP client cannot talk to this server.
//! Use `ManagementClient` (feature `mcp-jack-client`) or a program built on
//! the mcp-jack SDK.
//!
//! - [`ServerDir`] — the server key, client keys, invites and client configs.
//! - [`ManagementServer`] — serves a [`ToolSet`] to registered keys.
//! - [`upstream_tools`], [`lifecycle_tools`] — ready-made tools over your
//!   rotators and your program.
//!
//! ```text
//! let dir = ServerDir::new("mcp-jack");
//! // Once: the server key and a ready administrator config.
//! dir.init_admin(&NewClient::new("admin", "mcp-jack/admin", url, "my-proxy"))?;
//! let tools = upstream_tools(Arc::new(vec![("v4".to_owned(), rotator)]));
//! let server = ManagementServer::bind(
//!     "127.0.0.1:20083", &dir, ServerOptions::new("my-proxy"), tools).await?;
//! server.serve(shutdown_signal).await;
//! ```
//!
//! Who may do what: every registered key may call a [`Tool::read_only`] tool,
//! only administrator keys the others and the `jack.admin.*` tools of the
//! protocol. Bodies are encrypted by default ([`Encryption::Required`]).

mod client;
mod server;
mod tools;

#[cfg(test)]
mod tests;

#[cfg(feature = "mcp-jack-client")]
pub use client::{ClientError, ManagementClient};
pub use server::{
    DirLock, Encryption, Initialized, KeyInfo, ManagementServer, NewClient, PrivateWriter,
    ServerDir, ServerError, ServerOptions,
};
pub use tools::{
    lifecycle_tools, object_schema, optional_bool, optional_str, optional_u64, required_str,
    upstream_tools, Arg, Caller, Deferred, Lifecycle, Tool, ToolError, ToolSet, UpstreamSource,
};
