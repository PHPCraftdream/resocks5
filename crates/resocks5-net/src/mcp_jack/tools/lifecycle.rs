//! `server.status`, `server.reload`, `server.restart` and `server.shutdown`
//! over what the host provides.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use super::{object_schema, Arg, Tool, ToolError, ToolSet};

/// Lets the answer leave before the server it came from goes away.
const AFTER_ANSWER: Duration = Duration::from_millis(300);

/// An answer and the action to run once it has been sent.
pub struct Deferred {
    answer: Value,
    then: Box<dyn FnOnce() + Send>,
}

impl std::fmt::Debug for Deferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Deferred")
            .field("answer", &self.answer)
            .finish_non_exhaustive()
    }
}

impl Deferred {
    /// Answers `answer`, then runs `then`.
    pub fn new(answer: Value, then: impl FnOnce() + Send + 'static) -> Self {
        Self {
            answer,
            then: Box::new(then),
        }
    }

    /// Runs the action after a moment and hands out the answer.
    fn schedule(self) -> Result<Value, ToolError> {
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| ToolError::Failed("no runtime to finish the request".to_owned()))?;
        let then = self.then;
        runtime.spawn(async move {
            tokio::time::sleep(AFTER_ANSWER).await;
            then();
        });
        Ok(self.answer)
    }
}

/// The running program, as far as management may control it.
pub trait Lifecycle: Send + Sync + 'static {
    /// What `server.status` answers.
    fn status(&self) -> Result<Value, ToolError>;

    /// Applies changed settings without interrupting service.
    fn reload(&self) -> Result<Value, ToolError>;

    /// Checks that a restart can succeed, then answers with the action that
    /// performs it.
    fn restart(&self, arguments: &Value) -> Result<Deferred, ToolError>;

    /// The arguments [`Lifecycle::restart`] accepts.
    fn restart_arguments(&self) -> &'static [Arg] {
        &[]
    }

    /// Stops the program.
    fn shutdown(&self) -> Result<Deferred, ToolError>;
}

/// `server.status` (any key) and `server.reload`, `server.restart`,
/// `server.shutdown` (administrators).
pub fn lifecycle_tools(host: Arc<dyn Lifecycle>) -> ToolSet {
    let restart_arguments = host.restart_arguments();
    let status = Arc::clone(&host);
    let reload = Arc::clone(&host);
    let restart = Arc::clone(&host);
    let shutdown = host;
    ToolSet::new()
        .with(
            Tool::new(
                "server.status",
                "State of the server: version, uptime, load.",
                move |_, _| status.status(),
            )
            .read_only(),
        )
        .with(Tool::new(
            "server.reload",
            "Apply changed settings without interrupting service.",
            move |_, _| reload.reload(),
        ))
        .with(
            Tool::new(
                "server.restart",
                "Check the settings on disk, then restart the server.",
                move |_, arguments| restart.restart(arguments)?.schedule(),
            )
            .input(object_schema(restart_arguments)),
        )
        .with(Tool::new(
            "server.shutdown",
            "Stop the server gracefully. It stays down until started again.",
            move |_, _| shutdown.shutdown()?.schedule(),
        ))
}
