use clap::Parser;
use serde_json::json;

use super::enable::listen_for;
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
        "--enable",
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
fn the_address_of_the_client_tells_where_to_listen() {
    for (url, listen) in [
        ("http://127.0.0.1:9000/mcp-jack", Some("127.0.0.1:9000")),
        ("http://localhost:9000/mcp-jack", Some("127.0.0.1:9000")),
        ("http://[::1]:9000/mcp-jack", Some("[::1]:9000")),
        ("http://203.0.113.7:9000/mcp-jack", Some("0.0.0.0:9000")),
        ("http://example.org/mcp-jack", Some("0.0.0.0:80")),
        ("http://[2001:db8::1]/mcp-jack", Some("[::]:80")),
        ("http://[2001:db8::1]:9000/mcp-jack", Some("[::]:9000")),
        ("http://abcdef.onion/mcp-jack", None),
        ("https://example.org/mcp-jack", None),
    ] {
        assert_eq!(listen_for(url).unwrap().as_deref(), listen, "{url}");
    }
    for url in [
        "example.org:9000",
        "http://:9000/mcp-jack",
        "http://a:b@example.org/mcp-jack",
        "http://example.org:0/mcp-jack",
        "http://example.org:99999/mcp-jack",
    ] {
        assert!(listen_for(url).is_err(), "{url}");
    }
}

#[test]
fn a_setting_value_is_json_or_a_string() {
    assert_eq!(setting_value("5"), json!(5));
    assert_eq!(setting_value("true"), json!(true));
    assert_eq!(setting_value("null"), json!(null));
    assert_eq!(setting_value("0.0.0.0"), json!("0.0.0.0"));
    assert_eq!(setting_value("[\"a\"]"), json!(["a"]));
}
