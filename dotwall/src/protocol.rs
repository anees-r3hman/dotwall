//! Versioned, length-prefixed JSON over a Unix socket (one request per connection).

use std::{fmt, path::PathBuf};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const DEFAULT_SOCKET: &str = "/run/dotwall.sock";
pub const PROTOCOL_VERSION: u32 = 2;
pub const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    #[default]
    Read,
    Config,
    Both,
}

impl Access {
    pub fn bits(self) -> u32 {
        match self {
            Self::Read => dotwall_common::ACCESS_READ,
            Self::Config => dotwall_common::ACCESS_CONFIG,
            Self::Both => dotwall_common::ACCESS_BOTH,
        }
    }
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Read => "read",
            Self::Config => "config",
            Self::Both => "both",
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum EntryType {
    #[default]
    Binary,
    Script,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub path: PathBuf,
    pub uid: u32,
    #[serde(default, rename = "type")]
    pub entry_type: EntryType,
    pub access: Access,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Register {
        path: PathBuf,
        uid: u32,
        access: Access,
        entry_type: Option<EntryType>,
        hash: Option<String>,
    },
    Unregister {
        path: PathBuf,
        uid: Option<u32>,
    },
    List,
    Query {
        pid: u32,
    },
    Reload,
    Log {
        last: usize,
        path: Option<PathBuf>,
    },
}

impl Request {
    pub fn requires_root(&self) -> bool {
        matches!(
            self,
            Self::Register { .. } | Self::Unregister { .. } | Self::Reload
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub executable: Option<PathBuf>,
    pub tracked_path: Option<PathBuf>,
    pub registration: Option<Registration>,
    /// Attribution only: ancestors do not confer permission on this process.
    pub registered_ancestor: Option<Registration>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRecord {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub operation: String,
    pub comm: String,
    /// Protected target pathname, with truncation explicitly indicated below.
    pub path: PathBuf,
    pub script: PathBuf,
    pub allowed: bool,
    pub path_truncated: bool,
    pub hook: String,
    pub device: u64,
    pub inode: u64,
    pub boot_id: String,
    pub observed_unix_ns: u64,
    pub timestamp_ns: u64,
    pub ancestor: Option<PathBuf>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum Response {
    Ok { message: String },
    Registrations(Vec<Registration>),
    Process(ProcessInfo),
    Events(Vec<EventRecord>),
    Error { message: String },
}

impl Response {
    pub fn error(error: impl fmt::Display) -> Self {
        Self::Error {
            message: error.to_string(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> {
    version: u32,
    message: T,
}

pub async fn send<W: AsyncWrite + Unpin, T: Serialize>(stream: &mut W, message: &T) -> Result<()> {
    let payload = serde_json::to_vec(&Envelope {
        version: PROTOCOL_VERSION,
        message,
    })?;

    if payload.len() > MAX_MESSAGE_SIZE {
        bail!("message exceeds {MAX_MESSAGE_SIZE} bytes");
    }

    stream.write_u32(payload.len() as u32).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;

    Ok(())
}

pub async fn receive<R: AsyncRead + Unpin, T: DeserializeOwned>(stream: &mut R) -> Result<T> {
    let length = stream
        .read_u32()
        .await
        .context("failed to read message length")? as usize;

    if length == 0 || length > MAX_MESSAGE_SIZE {
        bail!("invalid message length: {length}");
    }

    let mut payload = vec![0; length];
    stream
        .read_exact(&mut payload)
        .await
        .context("incomplete message")?;

    let envelope: Envelope<T> = serde_json::from_slice(&payload).context("invalid message")?;
    if envelope.version != PROTOCOL_VERSION {
        bail!("unsupported protocol version {}", envelope.version);
    }

    Ok(envelope.message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fragmented_round_trip() {
        let (mut client, mut server) = tokio::io::duplex(3);
        let writer =
            tokio::spawn(async move { send(&mut client, &Request::Query { pid: 123 }).await });
        assert!(matches!(
            receive(&mut server).await.unwrap(),
            Request::Query { pid: 123 }
        ));
        writer.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn rejects_large_frame_before_allocating() {
        let mut bytes = &((MAX_MESSAGE_SIZE as u32 + 1).to_be_bytes())[..];
        assert!(
            receive::<_, Request>(&mut bytes)
                .await
                .unwrap_err()
                .to_string()
                .contains("length")
        );
    }

    #[tokio::test]
    async fn rejects_version_and_invalid_access() {
        for payload in [
            r#"{"version":3,"message":{"command":"list"}}"#,
            r#"{"version":1,"message":{"command":"register","path":"/bin/cat","uid":0,"access":"write","entry_type":null,"hash":null}}"#,
        ] {
            let mut bytes = (payload.len() as u32).to_be_bytes().to_vec();
            bytes.extend_from_slice(payload.as_bytes());
            assert!(receive::<_, Request>(&mut bytes.as_slice()).await.is_err());
        }
    }
}
