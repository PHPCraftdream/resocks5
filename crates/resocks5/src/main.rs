mod auth;
mod cli;
mod config;
mod http_proxy;
mod logger;
mod server;

#[cfg(all(test, feature = "test-instrumentation"))]
#[path = "../../resocks5-net/src/session/testing/perf.rs"]
mod perf;

use anyhow::Result;
use clap::Parser;

fn main() -> Result<()> {
    let args = cli::Cli::parse();
    match args.command {
        Some(cli::Command::Start { dir }) => cli::service::start(dir),
        Some(cli::Command::Stop { dir, now }) => cli::service::stop(dir, now),
        Some(cli::Command::Restart { dir, now }) => cli::service::restart(dir, now),
        Some(cli::Command::Status { dir }) => cli::service::status(dir),
        Some(cli::Command::Autostart { action }) => match action {
            cli::AutostartAction::On { dir } => cli::service::autostart::on(dir),
            cli::AutostartAction::Off { own } => cli::service::autostart::off(own),
            cli::AutostartAction::Status => cli::service::autostart::status(),
        },
        Some(cli::Command::Users { action }) => cli::run_user_command(action),
        Some(cli::Command::McpJack(command)) => cli::run_mcp_jack(command),
        Some(cli::Command::Config) => {
            cli::print_config_docs();
            Ok(())
        }
        None => server::bootstrap::run_server(),
    }
}
