//! The proxy accounts of the users file, changed online with the same
//! operations as `resocks5 users`.

use std::path::Path;

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

use crate::cli::users::run_user_command::{
    build_added_user, commit_op_locked, validate_name, validate_password, UserOp,
};
use crate::config::{self, UsersConfig};

fn users() -> Result<UsersConfig> {
    config::load_or_init::load_or_init_users_at(Path::new(config::USERS_PATH))
}

/// Accounts without their hashes.
pub(super) fn list() -> Result<Value> {
    let accounts: Vec<Value> = users()?
        .users
        .iter()
        .map(|user| {
            json!({
                "name": user.name,
                "enabled": user.is_enabled,
                "direct": user.direct,
                "allowed_clients": user.allowed_clients,
                "password_set": user.hash != crate::auth::state::INIT_HASH,
            })
        })
        .collect();
    Ok(json!({ "accounts": accounts }))
}

fn commit(op: &UserOp) -> Result<()> {
    commit_op_locked(Path::new(config::USERS_PATH), op)
}

fn hash(password: &str) -> Result<String> {
    validate_password(password)?;
    let cost = config::cost_for_cli(Path::new(config::MAIN_PATH));
    crate::auth::compute_hash_with(password, cost)
}

pub(super) fn add(name: &str, password: Option<&str>) -> Result<()> {
    validate_name(name)?;
    let op = match password {
        Some(password) => UserOp::Add(build_added_user(name, hash(password)?)),
        None => UserOp::AddInit(build_added_user(
            name,
            crate::auth::state::INIT_HASH.to_owned(),
        )),
    };
    commit(&op)
}

pub(super) fn set_password(name: &str, password: &str) -> Result<()> {
    commit(&UserOp::SetPassword {
        name: name.to_owned(),
        hash: hash(password)?,
    })
}

pub(super) fn remove(name: &str) -> Result<()> {
    commit(&UserOp::Remove {
        name: name.to_owned(),
    })
}

pub(super) struct Update<'a> {
    pub(super) enabled: Option<bool>,
    pub(super) direct: Option<bool>,
    /// `Some(None)` removes the per-account rule.
    pub(super) allowed_clients: Option<Option<&'a str>>,
}

pub(super) fn update(name: &str, change: &Update<'_>) -> Result<()> {
    let mut ops = Vec::new();
    if let Some(rule) = change.allowed_clients {
        if let Some(rule) = rule {
            config::compile_allowed_clients(rule).map_err(|e| anyhow!("allowed_clients: {e}"))?;
        }
        ops.push(UserOp::SetAllowed {
            name: name.to_owned(),
            rule: rule.map(str::to_owned),
        });
    }
    if let Some(enabled) = change.enabled {
        ops.push(UserOp::SetEnabled {
            name: name.to_owned(),
            enabled,
        });
    }
    if let Some(direct) = change.direct {
        ops.push(UserOp::SetDirect {
            name: name.to_owned(),
            direct,
        });
    }
    if ops.is_empty() {
        return Err(anyhow!(
            "give at least one of `enabled`, `direct`, `allowed_clients`"
        ));
    }
    ops.iter().try_for_each(commit)
}
