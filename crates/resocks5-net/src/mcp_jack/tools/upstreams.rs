use std::sync::Arc;

use serde_json::{json, Value};

use super::{object_schema, optional_str, required_str, Arg, Tool, ToolError, ToolSet};
use crate::rating::UpstreamState;
use crate::rotator::{ProxyRotator, UpstreamHealth};

/// Where the upstream tools find the rotators.
///
/// It is asked on every call, so a host that swaps its rotators (a reload)
/// is seen at once.
pub trait UpstreamSource: Send + Sync + 'static {
    /// Every rotator with the name of its routing group.
    fn groups(&self) -> Vec<(String, Arc<ProxyRotator>)>;
}

impl UpstreamSource for Vec<(String, Arc<ProxyRotator>)> {
    fn groups(&self) -> Vec<(String, Arc<ProxyRotator>)> {
        self.clone()
    }
}

const SELECT: &[Arg] = &[
    ("host", "string", "Upstream host", true),
    ("port", "integer", "Upstream port", true),
    ("group", "string", "Only this routing group", false),
];

/// `upstream.list` (any key), `upstream.quarantine` and `upstream.release`
/// (administrators).
pub fn upstream_tools(source: Arc<dyn UpstreamSource>) -> ToolSet {
    let list = Arc::clone(&source);
    let quarantine = Arc::clone(&source);
    let release = source;
    ToolSet::new()
        .with(
            Tool::new(
                "upstream.list",
                "Upstreams of every routing group with their health. No passwords.",
                move |_, _| Ok(json!({ "upstreams": entries(&list.groups()) })),
            )
            .read_only(),
        )
        .with(
            Tool::new(
                "upstream.quarantine",
                "Take an upstream out of rotation now; background probes bring it back.",
                move |_, args| {
                    let count = select(&quarantine.groups(), args, |rotator, entry| {
                        rotator.quarantine_now(&entry.proxy).is_some()
                    })?;
                    Ok(json!({ "quarantined": count }))
                },
            )
            .input(object_schema(SELECT)),
        )
        .with(
            Tool::new(
                "upstream.release",
                "Put a quarantined upstream back into rotation.",
                move |_, args| {
                    let count = select(&release.groups(), args, |rotator, entry| {
                        rotator.record_success(&entry.proxy);
                        true
                    })?;
                    Ok(json!({ "released": count }))
                },
            )
            .input(object_schema(SELECT)),
        )
}

fn entries(groups: &[(String, Arc<ProxyRotator>)]) -> Vec<Value> {
    groups
        .iter()
        .flat_map(|(group, rotator)| {
            rotator.health().into_iter().map(move |entry| {
                let state = match entry.health.state {
                    UpstreamState::Alive => "alive",
                    UpstreamState::Quarantined => "quarantined",
                    UpstreamState::Probation => "probation",
                };
                json!({
                    "group": group,
                    "protocol": format!("{:?}", entry.proxy.protocol).to_lowercase(),
                    "host": entry.proxy.host,
                    "port": entry.proxy.port,
                    "user": entry.proxy.user,
                    "gate_level": entry.proxy.gate_level,
                    "state": state,
                    "remaining_sec": entry.health.remaining.as_secs(),
                    "trips": entry.health.trips,
                    "failures": entry.health.consecutive,
                })
            })
        })
        .collect()
}

fn select(
    groups: &[(String, Arc<ProxyRotator>)],
    args: &Value,
    apply: impl Fn(&ProxyRotator, &UpstreamHealth) -> bool,
) -> Result<usize, ToolError> {
    let host = required_str(args, "host")?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = args
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .ok_or_else(|| ToolError::InvalidArguments("`port` must be 1..65535".to_owned()))?;
    let only = optional_str(args, "group")?;
    let mut found = false;
    let mut count = 0;
    for (group, rotator) in groups {
        if only.is_some_and(|only| only != group) {
            continue;
        }
        for entry in rotator.health() {
            if entry.proxy.host == host && entry.proxy.port == port {
                found = true;
                count += usize::from(apply(rotator, &entry));
            }
        }
    }
    if !found {
        return Err(ToolError::Failed(format!("no upstream {host}:{port}")));
    }
    // Only a rotator without a quarantine policy refuses.
    if count == 0 {
        return Err(ToolError::Failed(format!(
            "quarantine is disabled for {host}:{port}"
        )));
    }
    Ok(count)
}
