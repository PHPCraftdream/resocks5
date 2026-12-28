use std::path::PathBuf;

use super::launchd::{plist, Launchd};
use super::systemd::{unit, Systemd};
use super::windows::command_line;
use super::{Backend, Entry};

fn entry(exe: &str, dir: &str) -> Entry {
    Entry {
        exe: exe.to_owned(),
        dir: dir.to_owned(),
    }
}

fn temp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("resocks5-autostart-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Writes, reads back and removes the entry of one backend.
fn round_trip(backend: &dyn Backend) {
    assert!(backend.registered().unwrap().is_none());
    backend.disable().unwrap();

    let exe = "/opt/a b/resocks5";
    backend.enable(&entry(exe, "/srv/old")).unwrap();
    backend.enable(&entry(exe, "/srv/new")).unwrap();
    let registered = backend.registered().unwrap().unwrap();
    assert!(
        registered.command.contains("/srv/new"),
        "{}",
        registered.command
    );
    assert!(!registered.blocked);
    assert!(backend.runs(&registered, exe));
    // An uninstaller of another copy leaves it alone.
    assert!(!backend.runs(&registered, "/opt/a b/resocks5-other"));
    assert!(!backend.runs(&registered, "/opt/a"));

    backend.disable().unwrap();
    assert!(backend.registered().unwrap().is_none());
}

#[test]
fn a_unit_escapes_what_systemd_would_expand() {
    let text = unit(&entry("/opt/my tools/resocks5", r#"/srv/50% $HOME "x""#));
    let start = r#"ExecStart="/opt/my tools/resocks5" "start" "--dir" "/srv/50%% $$HOME \"x\"""#;
    let stop = r#"ExecStop="/opt/my tools/resocks5" "stop" "--dir" "/srv/50%% $$HOME \"x\"""#;
    assert!(text.lines().any(|line| line == start), "{text}");
    assert!(text.lines().any(|line| line == stop), "{text}");
}

#[test]
fn a_systemd_unit_is_kept_and_removed() {
    let dir = temp("systemd");
    let backend = Systemd { dir: dir.clone() };
    round_trip(&backend);

    // `systemctl --user disable` removes the link only.
    backend.enable(&entry("/bin/resocks5", "/srv")).unwrap();
    std::fs::remove_file(dir.join("default.target.wants/resocks5.service")).unwrap();
    assert!(backend.registered().unwrap().unwrap().blocked);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_launch_agent_is_kept_and_removed() {
    let dir = temp("launchd");
    round_trip(&Launchd { dir: dir.clone() });
    let _ = std::fs::remove_dir_all(&dir);

    let text = plist(&entry("/a<b/resocks5", "/srv/R&D"));
    assert!(text.contains("<string>/a&lt;b/resocks5</string>"), "{text}");
    assert!(text.contains("<string>/srv/R&amp;D</string>"), "{text}");
}

#[test]
fn a_run_value_quotes_as_windows_reads() {
    let exe = r"C:\Program Files\resocks5\resocks5.exe";
    assert_eq!(
        command_line(&entry(exe, r"C:\proxy")),
        r#""C:\Program Files\resocks5\resocks5.exe" start --dir C:\proxy"#
    );
    // A trailing backslash must not swallow the closing quote.
    assert_eq!(
        command_line(&entry("r.exe", r"C:\my proxy\")),
        r#""r.exe" start --dir "C:\my proxy\\""#
    );
}

#[cfg(windows)]
#[test]
fn a_run_value_is_kept_and_removed() {
    use super::windows::{registry, Registry};

    // Keys of this test only: the real autostart is not touched.
    let root = format!(r"Software\resocks5-test-{}", std::process::id());
    let backend = Registry {
        run: format!(r"{root}\Run"),
        approved: format!(r"{root}\Approved"),
    };
    let _ = registry::delete_tree(&root);
    assert!(backend.registered().unwrap().is_none());
    backend.disable().unwrap();

    let exe = r"C:\Пример a b\resocks5.exe";
    backend.enable(&entry(exe, r"C:\old")).unwrap();
    backend.enable(&entry(exe, r"C:\новый каталог")).unwrap();
    let registered = backend.registered().unwrap().unwrap();
    assert_eq!(
        registered.command,
        command_line(&entry(exe, r"C:\новый каталог"))
    );
    assert!(!registered.blocked);
    assert!(backend.runs(&registered, &exe.to_lowercase()));
    assert!(!backend.runs(&registered, r"C:\other\resocks5.exe"));

    let long = "x".repeat(260);
    assert!(backend.enable(&entry(exe, &long)).is_err());

    backend.disable().unwrap();
    assert!(backend.registered().unwrap().is_none());
    registry::delete_tree(&root).unwrap();
}
