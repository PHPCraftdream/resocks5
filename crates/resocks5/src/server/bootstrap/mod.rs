mod log_drain;
mod mcp_jack;
mod runtime;
pub(crate) mod startup;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod upstream_auth_tests;

pub(crate) use mcp_jack::check_config as check_management;
pub(crate) use mcp_jack::set_value;
pub(crate) use runtime::run_server;

// In scope so `use super::*` in tests.rs resolves exactly as it did
// when this code lived at the crate root.
#[cfg(test)]
use log_drain::*;
#[cfg(test)]
use runtime::*;
#[cfg(test)]
use startup::*;
