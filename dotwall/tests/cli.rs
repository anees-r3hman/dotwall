use std::{fs, process::Command};

use dotwall::protocol::{self, Request, Response};
use tokio::net::UnixListener;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_exchanges_requests_and_propagates_daemon_errors() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = tokio::spawn(async move {
        for success in [true, false] {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert!(matches!(
                protocol::receive::<_, Request>(&mut stream).await.unwrap(),
                Request::List
            ));
            let response = if success {
                Response::Registrations(Vec::new())
            } else {
                Response::error("test daemon failure")
            };
            protocol::send(&mut stream, &response).await.unwrap();
        }
    });
    for success in [true, false] {
        let socket = socket.clone();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_dotwall-ctl"))
                .args(["list", "--json", "--socket"])
                .arg(socket)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert_eq!(output.status.success(), success);
        let response: Response = serde_json::from_slice(&output.stdout).unwrap();
        if success {
            assert!(matches!(response, Response::Registrations(entries) if entries.is_empty()));
        } else {
            assert!(
                matches!(response, Response::Error { message } if message == "test daemon failure")
            );
            assert!(String::from_utf8_lossy(&output.stderr).contains("test daemon failure"));
        }
    }
    server.await.unwrap();
}

#[test]
fn config_check_runs_without_bpf_or_root() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = dir.path().join("secrets");
    fs::create_dir(&secrets).unwrap();
    fs::write(secrets.join("key"), "secret").unwrap();
    let config = dir.path().join("config");
    fs::write(
        &config,
        format!(
            "credential_paths: [{}]\nconfig_paths: []\ninterpreters: []\n",
            secrets.display()
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_dotwall"))
        .args(["--check", "--config"])
        .arg(&config)
        .args(["--ebpf", "/nonexistent-object"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("0 registrations, 2 protected inodes")
    );
    fs::write(&config, "daemon:\n  rescan_interval_secs: 0\n").unwrap();
    assert!(
        !Command::new(env!("CARGO_BIN_EXE_dotwall"))
            .args(["--check", "--config"])
            .arg(config)
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn disconnected_cli_fails_with_actionable_error() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_dotwall-ctl"))
        .args(["list", "--socket"])
        .arg(dir.path().join("missing.sock"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("is dotwall running?"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follow_deduplicates_history_and_disables_failed_notifications() {
    use dotwall::protocol::EventRecord;
    use std::{os::unix::fs::PermissionsExt, time::Duration};

    fn record(timestamp_ns: u64, allowed: bool) -> EventRecord {
        EventRecord {
            pid: 42,
            ppid: 0,
            uid: 1000,
            operation: "read".into(),
            comm: "cat".into(),
            path: "/secret".into(),
            script: "/bin/cat".into(),
            allowed,
            path_truncated: false,
            hook: "file_open".into(),
            device: 1,
            inode: 2,
            boot_id: "test".into(),
            observed_unix_ns: 0,
            timestamp_ns,
            ancestor: None,
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let listener = UnixListener::bind(&socket).unwrap();
    let notification_log = dir.path().join("notifications");
    let notifier = dir.path().join("notify-send");
    fs::write(
        &notifier,
        "#!/bin/sh\nprintf 'notification\\n' >> \"$DOTWALL_TEST_NOTIFICATION_LOG\"\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&notifier, fs::Permissions::from_mode(0o755)).unwrap();
    let server = tokio::spawn(async move {
        let backlog = record(1, false);
        let new_denial = record(2, false);
        let allowed = record(4, true);
        let batches = [
            vec![backlog.clone()],
            vec![backlog, new_denial.clone(), allowed.clone()],
            vec![new_denial, allowed, record(3, false)],
        ];
        for response in batches
            .into_iter()
            .map(Response::Events)
            .chain(std::iter::once(Response::error("end test stream")))
        {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert!(matches!(
                protocol::receive::<_, Request>(&mut stream).await.unwrap(),
                Request::Log { .. }
            ));
            protocol::send(&mut stream, &response).await.unwrap();
        }
    });
    // PATH and notification-log configuration belong to the child only; the
    // test never mutates process-global environment or uses a real desktop.
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_dotwall-ctl"))
            .args(["log", "--follow", "--notify", "--json", "--socket"])
            .arg(&socket)
            .env("PATH", dir.path())
            .env("DOTWALL_TEST_NOTIFICATION_LOG", &notification_log)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        !output.status.success(),
        "the mock daemon ends the stream with a non-event response"
    );
    let responses: Vec<_> = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter::<Response>()
        .map(|response| match response.unwrap() {
            Response::Events(records) => records,
            other => panic!("unexpected response: {other:?}"),
        })
        .collect();
    assert_eq!(responses.len(), 3);
    let timestamps: Vec<Vec<_>> = responses
        .iter()
        .map(|records| records.iter().map(|record| record.timestamp_ns).collect())
        .collect();
    assert_eq!(timestamps, vec![vec![1], vec![2, 4], vec![3]]);
    assert_eq!(
        fs::read_to_string(notification_log).unwrap(),
        "notification\n"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr.matches("desktop notifications unavailable").count(),
        1
    );
    assert!(stderr.contains("unexpected response to log command"));
    server.await.unwrap();
}
