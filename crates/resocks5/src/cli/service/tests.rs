use std::path::PathBuf;

use super::home::{has_settings, pick};
use super::instance::{running, Instance, Record};

fn temp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("resocks5-service-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn the_settings_directory_is_named_found_or_personal() {
    let current = temp("pick");
    // Absolute on every system: Windows would put a drive before "/users".
    let user = std::env::temp_dir().join("resocks5-service-never-made");
    let user = user.as_path();
    let named = Some(PathBuf::from("named"));
    let explicit = Some(PathBuf::from("given"));
    assert_eq!(pick(None, None, &current, user), user);
    assert_eq!(
        pick(None, named.clone(), &current, user),
        current.join("named")
    );
    assert_eq!(pick(explicit, named, &current, user), current.join("given"));

    std::fs::write(current.join(crate::config::MAIN_PATH), "").unwrap();
    assert!(has_settings(&current));
    assert_eq!(pick(None, None, &current, user), current);
    let _ = std::fs::remove_dir_all(&current);
}

#[test]
fn a_server_is_seen_only_while_it_holds_its_directory() {
    let dir = temp("instance");
    assert!(running(&dir).is_none());
    // Looking creates nothing.
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

    let instance = Instance::register(&dir).unwrap();
    assert!(running(&dir).is_some_and(|record| record.is_none()));
    instance.ready(&Record {
        pid: 7,
        listen: "127.0.0.1:1".to_owned(),
        ..Record::default()
    });
    let record = running(&dir).unwrap().unwrap();
    assert_eq!((record.pid, record.listen.as_str()), (7, "127.0.0.1:1"));

    drop(instance);
    assert!(running(&dir).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_stop_request_reaches_only_its_own_pid() {
    let dir = temp("stop");
    let instance = Instance::register(&dir).unwrap();
    let wait = std::time::Duration::from_millis(600);

    super::instance::request_stop(&dir, std::process::id().wrapping_add(1), false).unwrap();
    assert!(
        tokio::time::timeout(wait, instance.stop_requested())
            .await
            .is_err(),
        "another pid was asked"
    );
    super::instance::request_stop(&dir, std::process::id(), true).unwrap();
    let now = tokio::time::timeout(wait, instance.stop_requested())
        .await
        .unwrap();
    assert!(now);
    drop(instance);
    let _ = std::fs::remove_dir_all(&dir);
}
