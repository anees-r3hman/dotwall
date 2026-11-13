//! Characterization tests for the public interfaces retained by the refactor.

use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use dotwall::{
    config::Config,
    policy,
    protocol::{Access, EntryType, Registration, Request, Response},
};
use dotwall_common::{PATH_CREDENTIAL, RULE_ANCESTOR};

#[test]
fn overlapping_roots_preserve_credential_class_and_ancestor_rules() {
    let dir = tempfile::tempdir().unwrap();
    // Keep this directory replaceable even when tests run under fakeroot.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o770)).unwrap();
    let root = dir.path().join("config");
    let secret = root.join("credentials");
    fs::create_dir_all(&secret).unwrap();
    let file = secret.join("key");
    fs::write(&file, "secret").unwrap();
    let config = Config {
        config_paths: vec![
            root.to_str().unwrap().into(),
            secret.to_str().unwrap().into(),
        ],
        credential_paths: vec![secret.to_str().unwrap().into()],
        interpreters: Vec::new(),
        ..Config::default()
    };
    let snapshot = policy::snapshot(&config, Path::new("/bin/daemon")).unwrap();
    assert_eq!(
        snapshot.paths[&policy::file_id(&fs::metadata(file).unwrap())],
        PATH_CREDENTIAL
    );
    assert!(
        snapshot
            .rules
            .values()
            .any(|class| class & RULE_ANCESTOR != 0)
    );
    assert!(
        snapshot
            .rules
            .values()
            .any(|class| class & 3 == PATH_CREDENTIAL)
    );
}

#[test]
fn all_registrations_in_a_snapshot_share_a_nonzero_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let registrations = ["one", "two"].map(|name| {
        let path = dir.path().join(name);
        fs::write(&path, "#!/bin/sh\n").unwrap();
        Registration {
            path,
            uid: 1000,
            access: Access::Read,
            entry_type: EntryType::Script,
            hash: None,
        }
    });
    let config = Config {
        registrations: registrations.into(),
        credential_paths: Vec::new(),
        config_paths: Vec::new(),
        interpreters: Vec::new(),
        ..Config::default()
    };
    let snapshot = policy::snapshot(&config, Path::new("/bin/daemon")).unwrap();
    let epochs: Vec<_> = snapshot.entries.values().map(|entry| entry.epoch).collect();
    assert_eq!(epochs.len(), 2);
    assert_ne!(epochs[0], 0);
    assert_eq!(epochs[0], epochs[1]);
}

#[test]
fn registration_and_request_serialization_keep_their_distinct_type_fields() {
    let entry = Registration {
        path: "/bin/test".into(),
        uid: 1000,
        access: Access::Both,
        entry_type: EntryType::Script,
        hash: None,
    };
    assert_eq!(
        serde_json::to_value(&entry).unwrap(),
        serde_json::json!({
            "path": "/bin/test", "uid": 1000, "access": "both", "type": "script"
        })
    );
    let request = Request::Register {
        path: entry.path.clone(),
        uid: entry.uid,
        access: entry.access,
        entry_type: Some(entry.entry_type),
        hash: None,
    };
    assert_eq!(
        serde_json::to_value(request).unwrap(),
        serde_json::json!({
            "command": "register", "path": "/bin/test", "uid": 1000,
            "access": "both", "entry_type": "script", "hash": null
        })
    );
    let yaml = serde_yaml::to_string(&entry).unwrap();
    assert_eq!(serde_yaml::from_str::<Registration>(&yaml).unwrap(), entry);
    assert_eq!(
        serde_json::to_value(Response::Registrations(vec![entry])).unwrap()["status"],
        "registrations"
    );
}
