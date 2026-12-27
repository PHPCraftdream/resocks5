//! The client side: the `client.json` format of the mcp-jack commands and,
//! with feature `mcp-jack-client`, a client that reads it.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// `client.json` (spec 07 section 5), as the mcp-jack commands read it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClientConfig {
    pub(super) version: u32,
    pub(super) endpoint: String,
    pub(super) aud: String,
    pub(super) server_public_key: String,
    pub(super) server_kid: String,
    pub(super) key_file: PathBuf,
    pub(super) key_format: String,
    pub(super) call_timeout_ms: u64,
    /// Only the legacy era is spoken by [`ManagementClient`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) era: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) encryption: Option<String>,
}

#[cfg(feature = "mcp-jack-client")]
pub use connect::{ClientError, ManagementClient};

#[cfg(feature = "mcp-jack-client")]
mod connect {
    use std::fmt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use ::mcp_jack::client::http_transport::HttpTransport;
    use ::mcp_jack::client::signer::InMemorySigner;
    use ::mcp_jack::client::{Client, RpcClientBuilder};
    use ::mcp_jack::encoding::{decode_b64url_fixed, key_id};
    use serde_json::Value;

    use super::ClientConfig;
    use crate::mcp_jack::server::Encryption;

    /// Why a management call did not succeed.
    #[derive(Debug)]
    #[non_exhaustive]
    pub enum ClientError {
        /// The client config or its key file is not usable.
        Config(String),
        /// The call failed, or the server refused it.
        Call(String),
    }

    impl fmt::Display for ClientError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let (Self::Config(why) | Self::Call(why)) = self;
            f.write_str(why)
        }
    }

    impl std::error::Error for ClientError {}

    fn config(why: impl Into<String>) -> ClientError {
        ClientError::Config(why.into())
    }

    /// The key file as written, or the file of that name next to the config,
    /// so that a copied pair of files works without editing.
    fn key_path(config: &Path, written: &Path) -> PathBuf {
        if written.is_file() {
            return written.to_path_buf();
        }
        let beside = config.parent().unwrap_or_else(|| Path::new("."));
        written
            .file_name()
            .map_or_else(|| written.to_path_buf(), |name| beside.join(name))
    }

    /// A blocking client of a management server. Call it from outside async
    /// code, or through `spawn_blocking`.
    pub struct ManagementClient {
        inner: Client,
    }

    impl fmt::Debug for ManagementClient {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("ManagementClient").finish_non_exhaustive()
        }
    }

    impl ManagementClient {
        /// Reads a `client.json` with a `raw-seed` key.
        pub fn open(path: impl AsRef<Path>) -> Result<Self, ClientError> {
            let path = path.as_ref();
            let text = std::fs::read_to_string(path)
                .map_err(|e| config(format!("read {}: {e}", path.display())))?;
            let file: ClientConfig = serde_json::from_str(&text)
                .map_err(|e| config(format!("parse {}: {e}", path.display())))?;
            if file.version != 1 {
                return Err(config("client config version must be 1"));
            }
            if file.key_format != "raw-seed" {
                return Err(config("only raw-seed keys are read"));
            }
            if file.era.as_deref().is_some_and(|era| era != "legacy") {
                return Err(config("only the legacy era is spoken"));
            }
            let encryption = file.encryption.as_deref().unwrap_or("off");
            let encryption = Encryption::parse(encryption)
                .ok_or_else(|| config("encryption must be off, optional or required"))?;
            let server_key: [u8; 32] = decode_b64url_fixed(&file.server_public_key, 32)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| config("server_public_key is not a key"))?;
            if key_id(&server_key) != file.server_kid {
                return Err(config("server_kid does not belong to server_public_key"));
            }
            let key_file = key_path(path, &file.key_file);
            let seed = std::fs::read(&key_file)
                .map_err(|e| config(format!("read {}: {e}", key_file.display())))?;
            let signer =
                Arc::new(InMemorySigner::from_seed(&seed).map_err(|e| config(e.to_string()))?);
            let transport = HttpTransport::builder()
                .timeout(Duration::from_millis(
                    file.call_timeout_ms.clamp(100, 30_000),
                ))
                .build()
                .map_err(|e| config(e.to_string()))?;
            let inner = RpcClientBuilder::new(
                file.endpoint,
                file.aud,
                signer,
                server_key,
                Arc::new(transport),
            )
            .encryption(encryption.protocol())
            .try_build()
            .map_err(|e| config(e.to_string()))?;
            Ok(Self { inner })
        }

        /// The tools the server offers to this key.
        pub fn tools(&self) -> Result<Value, ClientError> {
            self.inner
                .call("tools/list", None)
                .map_err(|e| ClientError::Call(e.to_string()))
        }

        /// Calls one tool and returns its result object.
        pub fn call(&self, tool: &str, arguments: &Value) -> Result<Value, ClientError> {
            self.inner
                .call_tool_raw(tool, Some(arguments))
                .map_err(|e| ClientError::Call(e.to_string()))
        }
    }
}
