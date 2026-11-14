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
