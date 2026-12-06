//! Run explicitly as root on a disposable Linux 6.16+ host. No real home or
//! credential paths are configured: fixtures use a temporary directory under
//! /run, or under DOTWALL_TEST_ROOT to exercise a different filesystem.

use dotwall::{
    config::Config,
    kernel::Kernel,
    policy::{self, Maps},
    protocol::{Access, EntryType, Registration, Request, Response},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::{fs::PermissionsExt, net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TEST_UID: u32 = 65534;

struct Fixtures(PathBuf);
impl Drop for Fixtures {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn invoke(binary: &Path, op: &str, path: &Path, deny: bool, extra: Option<&str>) {
    let output = Command::new(binary)
        .args(["--ignored", "--exact", "enforcement_probe", "--nocapture"])
        .uid(TEST_UID)
        .gid(TEST_UID)
        .env("DOTWALL_TEST_OP", op)
        .env("DOTWALL_TEST_PATH", path)
        .env("DOTWALL_TEST_DENY", if deny { "1" } else { "0" })
        .env("DOTWALL_TEST_EXTRA", extra.unwrap_or(""))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{op}: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn request(socket: &Path, request: Request) -> Response {
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    dotwall::protocol::send(&mut stream, &request)
        .await
        .unwrap();
    dotwall::protocol::receive(&mut stream).await.unwrap()
}

fn pass_fd(binary: &Path, path: &Path, file: &File, deny: bool) {
    let (sender, receiver) = UnixStream::pair().unwrap();
    let mut control = [0usize; 4];
    let mut byte = [1u8];
    let mut vector = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) } as usize;
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as usize;
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<i32>(), file.as_raw_fd());
        assert_eq!(libc::sendmsg(sender.as_raw_fd(), &message, 0), 1);
        assert_eq!(libc::fcntl(receiver.as_raw_fd(), libc::F_SETFD, 0), 0);
    }
    invoke(
        binary,
        "receive_fd",
        path,
        deny,
        Some(&receiver.as_raw_fd().to_string()),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires root, BPF LSM, tracefs, and freshly built eBPF object; run on a disposable host"]
async fn live_enforcement() {
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "run this test explicitly as root"
    );
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = std::env::var_os("DOTWALL_TEST_ROOT").unwrap_or_else(|| "/run".into());
    let root = fs::canonicalize(parent)
        .unwrap()
        .join(format!("dotwall-test-{}-{unique}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let fixtures = Fixtures(root.clone());
    let data = root.join("data");
    let credentials = data.join("credentials");
    let config_dir = data.join("config");
    fs::create_dir_all(&credentials).unwrap();
    fs::create_dir(&config_dir).unwrap();
    for path in [&data, &credentials, &config_dir] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o777)).unwrap();
    }
    let key = credentials.join("key");
    fs::write(&key, "secret\n").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o666)).unwrap();
    let setting = config_dir.join("setting");
    fs::write(&setting, "config").unwrap();
    fs::set_permissions(&setting, fs::Permissions::from_mode(0o666)).unwrap();
    let alias = root.join("alias");
    fs::hard_link(&key, &alias).unwrap();
    let probe = root.join("probe");
    fs::copy(std::env::current_exe().unwrap(), &probe).unwrap();
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o755)).unwrap();
    let probe_alias = root.join("probe-alias");
    std::os::unix::fs::symlink(&probe, &probe_alias).unwrap();
    let shell = std::env::var_os("PATH")
        .unwrap()
        .to_string_lossy()
        .split(':')
        .map(|dir| Path::new(dir).join("sh"))
        .find(|path| path.is_file())
        .map(|path| fs::canonicalize(path).unwrap())
        .expect("sh must be installed");
    let socket = root.join("control.sock");
    let config_path = root.join("config.yaml");
    let log_path = root.join("events.jsonl");
    let mut config = Config {
        credential_paths: vec![credentials.to_str().unwrap().into()],
        // Overlap the broader config root with credentials: every matching
        // prefix must be examined, and credential protection must win.
        config_paths: vec![
            data.to_str().unwrap().into(),
            config_dir.to_str().unwrap().into(),
        ],
        interpreters: vec![shell.clone()],
        ..Config::default()
    };
    config.daemon.socket_path = socket.clone();
    config.daemon.rescan_interval_secs = 60;
    config.daemon.audit_log = Some(log_path.clone());
    fs::write(&config_path, serde_yaml::to_string(&config).unwrap()).unwrap();
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();
    let inherited = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&key)
        .unwrap();
    unsafe {
        libc::fcntl(inherited.as_raw_fd(), libc::F_SETFD, 0);
    }
    let stderr = root.join("daemon.log");
    let mut daemon = Running(
        Command::new(env!("CARGO_BIN_EXE_dotwall"))
            .args(["--config"])
            .arg(&config_path)
            .arg("--ebpf")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/ebpf/dotwall-ebpf.bpf.o"))
            .stderr(File::create(&stderr).unwrap())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let started = Instant::now();
    loop {
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "daemon failed: {}",
            fs::read_to_string(&stderr).unwrap()
        );
        if let Ok(Ok(mut connection)) = tokio::time::timeout(
            Duration::from_millis(100),
            tokio::net::UnixStream::connect(&socket),
        )
        .await
        {
            dotwall::protocol::send(&mut connection, &Request::List)
                .await
                .unwrap();
            if tokio::time::timeout(
                Duration::from_secs(1),
                dotwall::protocol::receive::<_, Response>(&mut connection),
            )
            .await
            .is_ok_and(|result| matches!(result, Ok(Response::Registrations(_))))
            {
                break;
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(90),
            "daemon startup timed out"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for op in ["read", "write", "unlink", "rename", "mmap"] {
        invoke(&probe, op, &key, true, None);
    }
    invoke(&probe, "read", &alias, true, None);
    invoke(
        &probe,
        "fd",
        &key,
        true,
        Some(&inherited.as_raw_fd().to_string()),
    );
    invoke(&probe, "read", &setting, false, None);
    invoke(
        &probe,
        "fd_mmap",
        &key,
        true,
        Some(&inherited.as_raw_fd().to_string()),
    );
    pass_fd(&probe, &key, &inherited, true);
    invoke(&probe, "write", &setting, true, None);
    invoke(
        &probe,
        "create",
        &credentials.join("not-yet-created"),
        true,
        None,
    );
    // A root-created inode after startup is immediately protected without rescanning.
    let fresh = credentials.join("fresh");
    fs::write(&fresh, "new secret").unwrap();
    fs::set_permissions(&fresh, fs::Permissions::from_mode(0o666)).unwrap();
    invoke(&probe, "read", &fresh, true, None);
    // Exercise several callback iterations on inodes absent from the startup
    // cache, and distinguish component prefixes from similarly named siblings.
    let mut deep = credentials.clone();
    for _ in 0..12 {
        deep.push("d");
    }
    fs::create_dir_all(&deep).unwrap();
    let deep_key = deep.join("key");
    fs::write(&deep_key, "deep secret").unwrap();
    fs::set_permissions(&deep_key, fs::Permissions::from_mode(0o666)).unwrap();
    invoke(&probe, "read", &deep_key, true, None);
    let sibling = data.join("credentials-sibling");
    fs::create_dir(&sibling).unwrap();
    let sibling_file = sibling.join("setting");
    fs::write(&sibling_file, "config, not credentials").unwrap();
    fs::set_permissions(&sibling_file, fs::Permissions::from_mode(0o666)).unwrap();
    invoke(&probe, "read", &sibling_file, false, None);
    assert!(matches!(
        request(
            &socket,
            Request::Register {
                path: probe.clone(),
                uid: TEST_UID,
                access: Access::Read,
                entry_type: Some(EntryType::Binary),
                hash: None
            }
        )
        .await,
        Response::Ok { .. }
    ));
    invoke(&probe_alias, "read", &key, false, None);
    invoke(
        &probe,
        "fd",
        &key,
        false,
        Some(&inherited.as_raw_fd().to_string()),
    );
    invoke(&probe, "write", &key, true, None);
    invoke(
        &probe,
        "fd_mprotect",
        &key,
        true,
        Some(&inherited.as_raw_fd().to_string()),
    );
    assert!(matches!(
        request(
            &socket,
            Request::Register {
                path: probe.clone(),
                uid: TEST_UID,
                access: Access::Config,
                entry_type: Some(EntryType::Binary),
                hash: None
            }
        )
        .await,
        Response::Ok { .. }
    ));
    invoke(&probe, "write", &setting, false, None);
    invoke(&probe, "read", &key, true, None);
    invoke(&probe, "read", &deep_key, true, None);
    assert!(matches!(
        request(
            &socket,
            Request::Register {
                path: probe.clone(),
                uid: TEST_UID,
                access: Access::Both,
                entry_type: Some(EntryType::Binary),
                hash: None
            }
        )
        .await,
        Response::Ok { .. }
    ));
    invoke(
        &probe,
        "create",
        &credentials.join("created-by-trusted"),
        false,
        None,
    );
    invoke(&probe, "mmap_write", &key, false, None);
    pass_fd(&probe, &key, &inherited, false);
    assert!(matches!(
        request(
            &socket,
            Request::Unregister {
                path: probe.clone(),
                uid: Some(TEST_UID)
            }
        )
        .await,
        Response::Ok { .. }
    ));
    invoke(&probe, "read", &key, true, None);
    // A registered interpreter must never implicitly approve arbitrary scripts.
    assert!(matches!(
        request(
            &socket,
            Request::Register {
                path: shell.clone(),
                uid: TEST_UID,
                access: Access::Both,
                entry_type: Some(EntryType::Binary),
                hash: None
            }
        )
        .await,
        Response::Error { .. }
    ));
    let script = root.join("script");
    fs::write(
        &script,
        format!("#!{}\nread value < {}\n", shell.display(), key.display()),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        request(
            &socket,
            Request::Register {
                path: script.clone(),
                uid: TEST_UID,
                access: Access::Read,
                entry_type: Some(EntryType::Script),
                hash: None
            }
        )
        .await,
        Response::Ok { .. }
    ));
    assert!(
        Command::new(&script)
            .uid(TEST_UID)
            .gid(TEST_UID)
            .status()
            .unwrap()
            .success(),
        "direct shebang identity must be approved"
    );
    assert!(
        !Command::new(&shell)
            .arg(&script)
            .uid(TEST_UID)
            .gid(TEST_UID)
            .status()
            .unwrap()
            .success(),
        "an interpreter argument must not spoof script identity"
    );
    // Persistent audit records report targets, not just executable names.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let Response::Events(events) = request(
        &socket,
        Request::Log {
            last: 100,
            path: Some(key.clone()),
        },
    )
    .await
    else {
        panic!("log response");
    };
    assert!(!events.is_empty());
    assert!(
        events
            .iter()
            .all(|event| event.path == key && !event.allowed)
    );
    assert!(!fs::read_to_string(&log_path).unwrap().is_empty());
    unsafe {
        libc::kill(daemon.0.id() as i32, libc::SIGTERM);
    }
    assert!(daemon.0.wait().unwrap().success());
    drop(daemon);
    drop(inherited);
    drop(fixtures);
}

#[test]
#[ignore = "requires root, BPF LSM, tracefs, and freshly built eBPF object; run on a disposable host"]
fn live_policy_replacement() {
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let parent = std::env::var_os("DOTWALL_TEST_ROOT").unwrap_or_else(|| "/run".into());
    let fixtures = tempfile::tempdir_in(parent).unwrap();
    let root = fs::canonicalize(fixtures.path()).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let credentials = root.join("credentials");
    fs::create_dir(&credentials).unwrap();

    let probe = root.join("probe");
    let untrusted = root.join("untrusted");
    let binary = std::env::current_exe().unwrap();
    for target in [&probe, &untrusted] {
        fs::copy(&binary, target).unwrap();
        fs::set_permissions(target, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let config = Config {
        credential_paths: vec![credentials.to_str().unwrap().into()],
        config_paths: Vec::new(),
        interpreters: Vec::new(),
        registrations: vec![Registration {
            path: probe.clone(),
            uid: TEST_UID,
            access: Access::Read,
            entry_type: EntryType::Binary,
            hash: None,
        }],
        ..Config::default()
    };
    let snapshot = policy::snapshot(&config, &binary).unwrap();
    let object = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/ebpf/dotwall-ebpf.bpf.o");
    let (mut kernel, mut maps, _events) = Kernel::load(&object).unwrap();
    maps.replace(&snapshot).unwrap();
    kernel.attach().unwrap();

    // The original snapshot cannot seed this alias. Its protection comes
    // from a path-rule lookup, and reinstalling the same rules must keep it.
    let key = credentials.join("key");
    let alias = root.join("alias");
    fs::write(&key, "fixture\n").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    fs::hard_link(&key, &alias).unwrap();
    invoke(&untrusted, "read", &key, true, None);
    maps.replace(&snapshot).unwrap();
    invoke(&untrusted, "read", &alias, true, None);
    invoke(&probe, "read", &alias, false, None);

    // A writable open revokes the registration without changing the version.
    drop(OpenOptions::new().write(true).open(&probe).unwrap());
    let assert_revoked = || {
        let error = Command::new(&probe)
            .arg("--list")
            .uid(TEST_UID)
            .gid(TEST_UID)
            .output()
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EACCES));
    };
    assert_revoked();
    maps.replace(&snapshot).unwrap();
    assert_revoked();

    let refreshed = policy::snapshot(&config, &binary).unwrap();
    maps.replace(&refreshed).unwrap();
    invoke(&probe, "read", &alias, false, None);
    maps.restore(&snapshot).unwrap();
    assert_revoked();
    invoke(&untrusted, "read", &alias, true, None);
}

#[test]
#[ignore = "internal child probe; only invoked by the live tests"]
fn enforcement_probe() {
    let op = std::env::var("DOTWALL_TEST_OP").expect("probe only runs under the live test");
    let path = PathBuf::from(std::env::var_os("DOTWALL_TEST_PATH").unwrap());
    let deny = std::env::var("DOTWALL_TEST_DENY").unwrap() == "1";
    let result: io::Result<()> = match op.as_str() {
        "read" => fs::read(&path).map(|_| ()),
        "write" => OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|mut file| file.write_all(b"x")),
        "create" => OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map(|_| ()),
        "unlink" => fs::remove_file(&path),
        "rename" => fs::rename(&path, path.with_extension("moved")),
        "fd" => {
            let fd = std::env::var("DOTWALL_TEST_EXTRA")
                .unwrap()
                .parse::<i32>()
                .unwrap();
            let mut byte = [0u8];
            let count = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
            if count < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
        "receive_fd" => {
            let fd = std::env::var("DOTWALL_TEST_EXTRA")
                .unwrap()
                .parse::<i32>()
                .unwrap();
            let mut control = [0usize; 4];
            let mut byte = [0u8];
            let mut vector = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
            message.msg_iov = &mut vector;
            message.msg_iovlen = 1;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = std::mem::size_of_val(&control);
            let size = unsafe { libc::recvmsg(fd, &mut message, 0) };
            let header = unsafe { libc::CMSG_FIRSTHDR(&message) };
            if size < 0 {
                Err(io::Error::last_os_error())
            } else if header.is_null() {
                Err(io::Error::from_raw_os_error(libc::EACCES))
            } else {
                assert_eq!(unsafe { (*header).cmsg_type }, libc::SCM_RIGHTS);
                let received =
                    unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<i32>()) };
                unsafe {
                    libc::close(received);
                }
                Ok(())
            }
        }
        "fd_mmap" | "fd_mprotect" => {
            let fd = std::env::var("DOTWALL_TEST_EXTRA")
                .unwrap()
                .parse::<i32>()
                .unwrap();
            let map = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    1,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    fd,
                    0,
                )
            };
            if map == libc::MAP_FAILED {
                Err(io::Error::last_os_error())
            } else {
                let result = if op == "fd_mprotect"
                    && unsafe { libc::mprotect(map, 1, libc::PROT_READ | libc::PROT_WRITE) } < 0
                {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                };
                unsafe {
                    libc::munmap(map, 1);
                }
                result
            }
        }
        "mmap" | "mmap_write" => {
            let file = OpenOptions::new()
                .read(true)
                .write(op == "mmap_write")
                .open(&path);
            file.and_then(|file| {
                let prot = libc::PROT_READ
                    | if op == "mmap_write" {
                        libc::PROT_WRITE
                    } else {
                        0
                    };
                let map = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        1,
                        prot,
                        libc::MAP_SHARED,
                        file.as_raw_fd(),
                        0,
                    )
                };
                if map == libc::MAP_FAILED {
                    Err(io::Error::last_os_error())
                } else {
                    unsafe {
                        libc::munmap(map, 1);
                    }
                    Ok(())
                }
            })
        }
        other => panic!("unknown probe {other}"),
    };
    if deny {
        assert!(
            result.is_err_and(|error| error.raw_os_error() == Some(libc::EACCES)),
            "{op} must be denied with EACCES"
        );
    } else {
        result.unwrap();
    }
}
