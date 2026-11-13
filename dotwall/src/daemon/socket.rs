//! Control-socket ownership, peer authentication, and bounded client I/O.

use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::net::{UnixListener, UnixStream};

use super::state::State;
use crate::{
    policy::Maps,
    protocol::{self, Request, Response},
};

pub(super) const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const MAX_CONNECTIONS: usize = 64;
// Reserve space for the protocol envelope around the serialized response.
const RESPONSE_ENVELOPE_RESERVE: usize = 64;

/// Recover only owned, connection-refused stale sockets under an exclusive
/// lock. Cleanup removes only our inode, never a replacement at the same path.
pub(super) struct SocketGuard {
    path: PathBuf,
    device: u64,
    inode: u64,
    _lock: File,
}

impl SocketGuard {
    pub(super) fn bind(path: &Path) -> Result<(UnixListener, Self)> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path.with_extension("lock"))?;

        let metadata = lock.metadata()?;
        let owner = unsafe { libc::geteuid() };
        if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
            bail!("insecure control socket lock file");
        }

        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            bail!("another dotwall daemon holds the control socket lock");
        }

        if let Ok(existing) = fs::symlink_metadata(path)
            && existing.file_type().is_socket()
            && existing.uid() == owner
            && StdUnixStream::connect(path)
                .is_err_and(|error| error.raw_os_error() == Some(libc::ECONNREFUSED))
        {
            let current = fs::symlink_metadata(path)?;
            if current.dev() == existing.dev() && current.ino() == existing.ino() {
                fs::remove_file(path)?;
            }
        }

        let listener = StdUnixListener::bind(path).with_context(|| {
            format!(
                "cannot bind {}; if a stale socket exists, remove it explicitly",
                path.display()
            )
        })?;

        let metadata = fs::symlink_metadata(path)?;
        let guard = Self {
            path: path.to_path_buf(),
            device: metadata.dev(),
            inode: metadata.ino(),
            _lock: lock,
        };
        // All authorization uses SO_PEERCRED, not filesystem write permission.
        fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
        listener.set_nonblocking(true)?;

        Ok((UnixListener::from_std(listener)?, guard))
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
            && let Err(error) = fs::remove_file(&self.path)
        {
            tracing::warn!(%error, path = ?self.path, "failed to remove control socket");
        }
    }
}

pub(super) async fn connection<M: Maps + 'static>(
    mut stream: UnixStream,
    state: Arc<Mutex<State<M>>>,
) -> Result<()> {
    let peer_uid = stream
        .peer_cred()
        .context("cannot obtain socket peer credentials")?
        .uid();

    let request = tokio::time::timeout(
        CONNECTION_TIMEOUT,
        protocol::receive::<_, Request>(&mut stream),
    )
    .await;

    let response = match request {
        Ok(Ok(request)) => tokio::task::spawn_blocking(move || {
            let mut state = state
                .lock()
                .map_err(|_| anyhow::anyhow!("daemon state is unavailable"))?;
            Ok::<_, anyhow::Error>(match state.handle(request, peer_uid) {
                Ok(response) => response,
                Err(error) => Response::error(format!("{error:#}")),
            })
        })
        .await
        .context("request handler failed")??,
        Ok(Err(error)) => Response::error(format!("{error:#}")),
        Err(_) => Response::error("request timed out"),
    };

    let response = if serde_json::to_vec(&response)?.len()
        > protocol::MAX_MESSAGE_SIZE - RESPONSE_ENVELOPE_RESERVE
    {
        Response::error(
            "response exceeds the frame limit; request fewer log events or narrow registrations",
        )
    } else {
        response
    };

    tokio::time::timeout(CONNECTION_TIMEOUT, protocol::send(&mut stream, &response))
        .await
        .context("response timed out")??;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlinked_lock_files_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let target = dir.path().join("target");
        fs::write(&target, "untouched").unwrap();
        std::os::unix::fs::symlink(&target, path.with_extension("lock")).unwrap();
        assert!(SocketGuard::bind(&path).is_err());
        assert_eq!(fs::read_to_string(target).unwrap(), "untouched");
        assert!(!path.exists());
    }

    #[test]
    fn writable_lock_files_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let lock = path.with_extension("lock");
        fs::write(&lock, "untouched").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(SocketGuard::bind(&path).is_err());
        assert_eq!(fs::read_to_string(lock).unwrap(), "untouched");
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn listening_sockets_are_not_recovered_as_stale() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let _listener = StdUnixListener::bind(&path).unwrap();
        let before = fs::symlink_metadata(&path).unwrap();
        assert!(SocketGuard::bind(&path).is_err());
        let after = fs::symlink_metadata(&path).unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        assert!(StdUnixStream::connect(path).is_ok());
    }
}
