use std::fs;
use std::path::PathBuf;

use sofia_iptsec::AuthPasswdStore;

fn temp_passwd_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sofia-iptsec-{name}-{}-{}.passwd",
        std::process::id(),
        std::thread::current().name().unwrap_or("thread")
    ))
}

const PASSWD: &str = concat!(
    "# Comment\n",
    "malformed line\n",
    "user1:secret:\n",
    // user2 has password "secret", too, represented as HA1.
    "user2:realm:4cbc2aff0b5b2b33675c0731c0db1c14\n",
    // duplicate user; the realm-specific entry must win for realm lookups.
    "user1:secret:realm\n",
    "\n"
);

#[test]
fn upstream_passwd_file_format_reload_and_override_behavior() {
    let path = temp_passwd_path("module-io");
    let _ = fs::remove_file(&path);
    fs::write(&path, PASSWD).unwrap();

    let mut store = AuthPasswdStore::load_htpasswd(&path).unwrap();
    let user1 = store.get("user1", "realm").expect("user1");
    assert_eq!(user1.realm, "realm");
    assert_eq!(user1.password.as_deref(), Some("secret"));

    let user2 = store.get("user2", "realm").expect("user2");
    assert_eq!(
        user2.ha1.as_deref(),
        Some("4cbc2aff0b5b2b33675c0731c0db1c14")
    );
    assert_eq!(user2.password, None);

    // Entries may have an empty realm as a wildcard, but an empty lookup
    // realm is not itself a wildcard for realm-specific entries.
    assert!(store.get("user2", "").is_none());
    assert_eq!(
        store
            .get("user1", "other-realm")
            .and_then(|entry| entry.password.as_deref()),
        Some("secret")
    );

    assert!(!store.reload_if_needed().unwrap());

    // A manually added entry survives reloads, but a file-backed entry with
    // the same user/realm overrides it while present, as in upstream.
    store.add_ha1("user3", "realm", "056595147630692bb29d1855089bc95b");
    let mut with_user3 = PASSWD.to_owned();
    with_user3.push_str("user3:realm:7df96b4718bd933af4883c8b73c96318\n");
    fs::write(&path, with_user3).unwrap();
    assert!(store.reload_if_needed().unwrap());
    assert_eq!(
        store
            .get("user3", "realm")
            .and_then(|entry| entry.ha1.as_deref()),
        Some("7df96b4718bd933af4883c8b73c96318")
    );

    fs::write(&path, "user1:secret:\n").unwrap();
    assert!(store.reload_if_needed().unwrap());
    assert!(store.get("user2", "realm").is_none());
    assert_eq!(
        store
            .get("user3", "realm")
            .and_then(|entry| entry.ha1.as_deref()),
        Some("056595147630692bb29d1855089bc95b")
    );

    fs::remove_file(&path).unwrap();
}

#[test]
fn malformed_and_comment_lines_are_skipped() {
    let path = temp_passwd_path("malformed");
    let _ = fs::remove_file(&path);
    fs::write(
        &path,
        "# comment\nmalformed\n:missing-user\nuser:pass:realm:identity\n",
    )
    .unwrap();
    let store = AuthPasswdStore::load_htpasswd(&path).unwrap();
    assert_eq!(store.len(), 1);
    let entry = store.get("user", "realm").unwrap();
    assert_eq!(entry.password.as_deref(), Some("pass"));
    assert_eq!(entry.ident.as_deref(), Some("identity"));
    fs::remove_file(&path).unwrap();
}

#[test]
fn deleting_password_file_revokes_file_backed_entries_until_recreated() {
    let path = temp_passwd_path("deleted-file");
    let _ = fs::remove_file(&path);
    fs::write(&path, "file-user:secret:realm\n").unwrap();
    let mut store = AuthPasswdStore::load_htpasswd(&path).unwrap();
    store.add_user("manual-user", "realm", "secret");

    fs::remove_file(&path).unwrap();
    assert!(store.reload_if_needed().unwrap());
    assert!(store.get("file-user", "realm").is_none());
    assert!(store.get("manual-user", "realm").is_some());

    fs::write(&path, "file-user:secret:realm\n").unwrap();
    assert!(store.reload_if_needed().unwrap());
    assert!(store.get("file-user", "realm").is_some());
    fs::remove_file(&path).unwrap();
}
