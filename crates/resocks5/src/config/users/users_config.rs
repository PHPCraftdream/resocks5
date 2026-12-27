use std::path::Path;

use anyhow::{anyhow, Context, Result};
use ktav::edit::{edit_value, insert_value, remove_value, EditError};
use ktav::Value;
use serde::{Deserialize, Serialize};

use super::users_file::write_atomic_text;
use crate::config::User;

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct UsersConfig {
    #[serde(default)]
    pub users: Vec<User>,
}

impl UsersConfig {
    /// Read once under UsersFileLock: indexes must refer to the exact text we edit.
    pub(crate) fn read_source(path: &Path) -> Result<(String, Self)> {
        let source =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let config = ktav::from_str(&source)
            .map_err(|_| anyhow!("invalid users file {}", path.display()))?;
        Ok((source, config))
    }
}

#[derive(Debug)]
pub(crate) enum UserEdit {
    Append,
    Remove(usize),
    Hash(usize),
    Enabled(usize),
    Direct(usize),
    AllowedClients(usize),
}

impl UserEdit {
    /// The caller holds UsersFileLock through the atomic replacement.
    pub(crate) fn persist(self, path: &Path, source: &str, updated: &UsersConfig) -> Result<()> {
        let edit = match self {
            Self::Append => {
                let user = updated.users.last().context("missing new user")?;
                upsert(source, "users", &appended_users(source, user)?)
            }
            Self::Remove(i) => remove_value(source, &format!("users.{i}")),
            Self::Hash(i) => edit_value(
                source,
                &format!("users.{i}.hash"),
                &Value::String(updated.users[i].hash.as_str().into()),
            ),
            Self::Enabled(i) => upsert(
                source,
                &format!("users.{i}.is_enabled"),
                &Value::Bool(updated.users[i].is_enabled),
            ),
            Self::Direct(i) => upsert(
                source,
                &format!("users.{i}.direct"),
                &Value::Bool(updated.users[i].direct),
            ),
            Self::AllowedClients(i) => {
                let path = format!("users.{i}.allowed_clients");
                match &updated.users[i].allowed_clients {
                    Some(rule) => upsert(source, &path, &Value::String(rule.as_str().into())),
                    None => match remove_value(source, &path) {
                        Err(EditError::NotFound) => Ok(source.to_owned()),
                        result => result,
                    },
                }
            }
        };
        // Editor diagnostics may include source text. Never log credentials.
        let text = edit.map_err(|_| {
            anyhow!(
                "cannot edit {} losslessly; check comments inside the affected entry or array",
                path.display()
            )
        })?;
        write_atomic_text(path, &text)
    }
}

fn upsert(source: &str, path: &str, value: &Value) -> Result<String, EditError> {
    match edit_value(source, path, value) {
        Err(EditError::NotFound) => insert_value(source, path, value),
        result => result,
    }
}

fn appended_users(source: &str, user: &User) -> Result<Value> {
    // KTAV 0.9 cannot append array items. Keep unknown fields in the original tree.
    let Value::Object(mut root) =
        ktav::parse(source).map_err(|_| anyhow!("invalid users document"))?
    else {
        anyhow::bail!("expected a users document");
    };
    let mut entries = match root.shift_remove("users") {
        Some(Value::Array(entries)) => entries,
        None => Vec::new(),
        _ => anyhow::bail!("expected a users array"),
    };
    entries.push(ktav::ser::to_value(user).map_err(|_| anyhow!("cannot encode new user"))?);
    Ok(Value::Array(entries))
}
