use serde_json::json;

use super::edit::set_value;
use super::{check_management, restart_required};
use crate::config::load_or_init::DEFAULT_MAIN_TEMPLATE;
use crate::config::{MainConfig, McpJackConfig};

fn template() -> MainConfig {
    ktav::from_str(DEFAULT_MAIN_TEMPLATE).unwrap()
}

#[test]
fn the_template_section_is_the_default() {
    let written = ktav::to_string(&template().mcp_jack).unwrap();
    let built_in = ktav::to_string(&McpJackConfig::default()).unwrap();
    assert_eq!(written, built_in);
    assert!(!McpJackConfig::default().enabled);
}

#[test]
fn a_setting_is_changed_in_place_and_comments_survive() {
    let text = set_value(
        DEFAULT_MAIN_TEMPLATE,
        "network.connect_timeout_sec",
        &json!(3),
    )
    .unwrap();
    let changed: MainConfig = ktav::from_str(&text).unwrap();
    assert_eq!(changed.network.connect_timeout_sec, 3);
    assert!(text.contains("## Outbound policy"), "{text}");
}

#[test]
fn a_missing_section_is_added() {
    let text = set_value("port: 1\n", "mcp_jack.enabled", &json!(true)).unwrap();
    assert!(text.contains("mcp_jack"), "{text}");
    assert!(text.contains("enabled"), "{text}");
}

#[test]
fn only_settings_bound_at_start_ask_for_a_restart() {
    let running = template();
    let mut next = running.clone();
    next.network.connect_timeout_sec += 1;
    next.banned_patterns.push("x".to_owned());
    assert!(restart_required(&running, &next).is_empty());
    next.port += 1;
    next.pool.enabled = true;
    assert_eq!(restart_required(&running, &next), ["port", "pool"]);
}

#[test]
fn a_restart_does_not_lock_management_out_by_accident() {
    let running = McpJackConfig {
        enabled: true,
        ..McpJackConfig::default()
    };
    let next = McpJackConfig::default();
    assert!(check_management(&running, &next, false).is_err());
    assert!(check_management(&running, &next, true).is_ok());
    let mut broken = running.clone();
    broken.encryption = "none".to_owned();
    assert!(check_management(&running, &broken, false).is_err());
}
