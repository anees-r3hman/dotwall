//! Minimal sd_notify support, including Linux abstract Unix socket addresses.
use anyhow::Result;
use std::{
    ffi::OsStr,
    os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    },
};

fn send(socket: &OsStr, message: &str) -> Result<()> {
    let bytes = socket.as_bytes();
    let address = if bytes.first() == Some(&b'@') {
        SocketAddr::from_abstract_name(&bytes[1..])?
    } else {
        SocketAddr::from_pathname(socket)?
    };

    UnixDatagram::unbound()?.send_to_addr(message.as_bytes(), &address)?;

    Ok(())
}

pub fn notify(message: &str) {
    if let Some(socket) = std::env::var_os("NOTIFY_SOCKET")
        && let Err(error) = send(&socket, message)
    {
        tracing::warn!(%error, "systemd notification failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sends_readiness_to_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let socket = UnixDatagram::bind(&path).unwrap();
        send(path.as_os_str(), "READY=1").unwrap();
        let mut bytes = [0; 32];
        let size = socket.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..size], b"READY=1");
    }
}
