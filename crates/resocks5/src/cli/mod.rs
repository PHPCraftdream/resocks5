//! Command-line interface. The bare binary still runs the server (the
//! historic behaviour); subcommands gate user management.
//!
//! Passwords are NEVER taken as CLI flags — only via interactive prompt
//! (with terminal echo disabled) so they don't leak into shell history,
//! `ps` output, or process-listing tools.

pub mod app;
pub mod command;
pub mod mcp_jack;
pub mod print_config_docs;
pub mod service;
pub mod users;

pub use app::Cli;
pub use command::{AutostartAction, Command};
pub use mcp_jack::run_mcp_jack;
pub use print_config_docs::print_config_docs;
pub use users::run_user_command::run_user_command;
pub use users::user_action::UserAction;
