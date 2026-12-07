#[cfg(feature = "server")]
use std::fs;
use std::io::{BufRead, BufReader, Write};
#[cfg(feature = "server")]
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
#[cfg(feature = "server")]
use tokio::net::{UnixListener, UnixStream as AsyncUnixStream};

use crate::client;
#[cfg(feature = "server")]
use crate::owner::OwnerPrincipal;
#[cfg(feature = "server")]
use crate::server;

#[cfg(target_os = "macos")]
const CONTROL_SOCKET: &str = "/var/run/wisp.sock";
#[cfg(not(target_os = "macos"))]
const CONTROL_SOCKET: &str = "/run/wisp/wisp.sock";

pub(crate) struct UnixClientTransport {
    socket_path: PathBuf,
}

#[cfg(feature = "server")]
struct SocketGuard(PathBuf);

#[cfg(feature = "server")]
pub(crate) struct UnixServerTransport {
    addr: &'static str,
    listener: UnixListener,
    allowed_owner: Option<OwnerPrincipal>,
    _guard: SocketGuard,
}

impl UnixClientTransport {
    pub(crate) fn default_socket() -> Self {
        Self {
            socket_path: PathBuf::from(CONTROL_SOCKET),
        }
    }
}

impl client::Transport for UnixClientTransport {
    fn is_available(&self) -> bool {
        self.socket_path.exists()
    }

    fn send(&self, request: &str, timeout: Duration) -> Result<String> {
        let mut stream = UnixStream::connect(&self.socket_path).context("failed to connect to helper control socket")?;
        stream.set_read_timeout(Some(timeout)).context("failed to set socket read timeout")?;
        stream.write_all(format!("{request}\n").as_bytes()).context("failed to write control request")?;

        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).context("failed to read control response")?;
        Ok(line)
    }
}

#[cfg(feature = "server")]
impl UnixServerTransport {
    pub(crate) fn bind(allowed_owner: Option<&OwnerPrincipal>) -> Result<Self> {
        let path = PathBuf::from(CONTROL_SOCKET);
        if let Some(parent) = path.parent() {
            if !parent.exists() {
                fs::create_dir_all(parent).with_context(|| format!("failed to create socket directory at {}", parent.display()))?;
            }
            #[cfg(not(target_os = "macos"))]
            fs::set_permissions(parent, fs::Permissions::from_mode(0o755))
                .with_context(|| format!("failed to set permissions on socket directory {}", parent.display()))?;
        }
        let _ = fs::remove_file(&path);

        let listener = UnixListener::bind(&path).with_context(|| format!("failed to bind control socket at {}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).context("failed to set permissions on control socket")?;
        if let Some(owner) = allowed_owner {
            chown(&path, Some(owner.uid()), Some(0)).with_context(|| format!("failed to set ownership on control socket for uid {}", owner.uid()))?;
        }

        Ok(Self {
            listener,
            addr: CONTROL_SOCKET,
            allowed_owner: allowed_owner.cloned(),
            _guard: SocketGuard(path),
        })
    }
}

#[cfg(feature = "server")]
impl server::Transport for UnixServerTransport {
    type Stream = AsyncUnixStream;

    fn addr(&self) -> &str {
        self.addr
    }

    async fn accept(&mut self) -> Result<Self::Stream> {
        loop {
            let (stream, _) = self.listener.accept().await.context("failed to accept unix control connection")?;
            let Ok(cred) = stream.peer_cred() else {
                log::warn!("rejected control client: unable to read peer credentials");
                continue;
            };
            if !OwnerPrincipal::is_uid_authorized(cred.uid(), self.allowed_owner.as_ref()) {
                log::warn!("rejected unauthorized control client, peer_uid={}, allowed_owner={:?}", cred.uid(), self.allowed_owner);
                continue;
            }
            return Ok(stream);
        }
    }
}

#[cfg(feature = "server")]
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        log::info!("removed control socket file, path={}", self.0.display());
    }
}
