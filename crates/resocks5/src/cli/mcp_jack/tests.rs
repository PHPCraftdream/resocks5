use clap::Parser;
use serde_json::json;

use super::remote::setting_value;
use crate::cli::{Cli, Command};

fn parses(args: &[&str]) {
    let cli = Cli::try_parse_from(args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
    assert!(matches!(cli.command, Some(Command::McpJack(_))));
}

#[test]
fn the_commands_parse() {
    parses(&["resocks5", "mcp-jack", "init"]);
    parses(&["resocks5", "mcp-jack", "creds", "add", "bob", "--admin"]);
    // One key in 64 begins with a dash.
    parses(&[
        "resocks5",
        "mcp-jack",
        "creds",
        "import",
        "phone",
        "--public-key",
        "-abc",
        "--admin",
    ]);
    parses(&["resocks5", "mcp-jack", "creds", "set-admin", "bob", "false"]);
    parses(&["resocks5", "mcp-jack", "status", "--client", "c.json"]);
    parses(&[
        "resocks5",
        "mcp-jack",
        "config",
        "set",
        "port",
        "1",
        "--no-apply",
    ]);
    parses(&[
        "resocks5",
        "mcp-jack",
        "admin",
        "user-list",
        "--config",
        "c.json",
    ]);
    parses(&["resocks5", "mcp-jack", "admin", "--help"]);
    parses(&[
        "resocks5",
        "mcp-jack",
        "account",
        "update",
        "a",
        "--enabled",
        "false",
    ]);
}

#[test]
fn a_setting_value_is_json_or_a_string() {
    assert_eq!(setting_value("5"), json!(5));
    assert_eq!(setting_value("true"), json!(true));
    assert_eq!(setting_value("null"), json!(null));
    assert_eq!(setting_value("0.0.0.0"), json!("0.0.0.0"));
    assert_eq!(setting_value("[\"a\"]"), json!(["a"]));
}
