use std::fs;
use std::future::Future;
use std::os::unix::fs::{PermissionsExt, chown};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};

use crate::model::{SessionSpec, Snapshot, TrafficSpeed};
use crate::wire::{self, ControlCmd, ControlResponse, HelperInfo};

const MAX_CONTROL_LINE_BYTES: u64 = 64 * 1024;

/// Tunnel session lifecycle contract implemented by the helper daemon and driven by [`Server`]
pub trait SessionHandler: Send + Sync + 'static {
    /// Starts or replaces the active tunnel session using `spec`
    fn start(&self, spec: SessionSpec) -> impl Future<Output = Result<()>> + Send;
    /// Stops the active tunnel session and releases utun interfaces and routes
    fn stop(&self) -> impl Future<Output = ()> + Send;
    /// Returns the active session snapshot, or `None` when idle
    fn snapshot(&self) -> impl Future<Output = Option<Snapshot>> + Send;
    /// Returns the active session transfer rates, or `None` when idle
    fn speed(&self) -> impl Future<Output = Option<TrafficSpeed>> + Send;
}

struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        log::info!("removed control socket file, path={}", self.0.display());
    }
}

/// Async control-plane server that binds the Unix domain socket, reports helper version metadata, and handles graceful signal shutdown
pub struct Server {
    socket_path: PathBuf,
    info: HelperInfo,
    allowed_uid: Option<u32>,
}

impl Server {
    /// Creates a control-plane server reporting `version` to connected clients
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            socket_path: PathBuf::from(wire::CONTROL_SOCKET),
            info: HelperInfo { version: version.into() },
            allowed_uid: None,
        }
    }

    /// Restricts non-root control socket access to the specified Unix user ID
    pub fn with_allowed_uid(mut self, uid: u32) -> Self {
        self.allowed_uid = Some(uid);
        self
    }

    /// Binds the control socket and dispatches client requests until `SIGTERM` or `SIGINT`, stopping `handler` cleanly before exit
    pub async fn serve<H: SessionHandler>(self, handler: H) -> Result<()> {
        let path = self.socket_path.clone();
        let _ = fs::remove_file(&path);

        let listener = UnixListener::bind(&path).with_context(|| format!("failed to bind control socket at {}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).context("failed to set permissions on control socket")?;
        if let Some(uid) = self.allowed_uid {
            chown(&path, Some(uid), Some(0)).with_context(|| format!("failed to set ownership on control socket for uid {uid}"))?;
        }
        let _guard = SocketGuard(path);

        let shared_handler = Arc::new(handler);
        let info = Arc::new(self.info);
        let allowed_uid = self.allowed_uid;
        let mut sigterm = signal(SignalKind::terminate()).context("failed to register SIGTERM handler")?;
        let mut sigint = signal(SignalKind::interrupt()).context("failed to register SIGINT handler")?;

        log::info!(
            "wisp helper server started, label={}, version={}, socket={}, allowed_uid={:?}",
            wire::HELPER_LABEL,
            info.version,
            wire::CONTROL_SOCKET,
            allowed_uid
        );

        loop {
            tokio::select! {
                _ = sigterm.recv() => {
                    log::info!("received SIGTERM, shutting down helper server");
                    break;
                }
                _ = sigint.recv() => {
                    log::info!("received SIGINT, shutting down helper server");
                    break;
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, _)) => {
                            let h = shared_handler.clone();
                            let i = info.clone();
                            tokio::spawn(async move {
                                Self::handle_client(stream, h, i, allowed_uid).await;
                            });
                        }
                        Err(e) => log::warn!("failed to accept control client: {e}"),
                    }
                }
            }
        }

        shared_handler.stop().await;
        log::info!("wisp helper server exited cleanly");
        Ok(())
    }

    fn is_uid_authorized(peer_uid: u32, allowed_uid: Option<u32>) -> bool {
        peer_uid == 0 || allowed_uid.is_some_and(|uid| peer_uid == uid)
    }

    async fn handle_client<H: SessionHandler>(stream: UnixStream, handler: Arc<H>, info: Arc<HelperInfo>, allowed_uid: Option<u32>) {
        let Ok(cred) = stream.peer_cred() else {
            log::warn!("rejected control client: unable to read peer credentials");
            return;
        };
        if !Self::is_uid_authorized(cred.uid(), allowed_uid) {
            log::warn!("rejected unauthorized control client, peer_uid={}, allowed_uid={:?}", cred.uid(), allowed_uid);
            return;
        }

        let (reader, mut writer) = stream.into_split();
        let mut line = String::new();
        if BufReader::new(reader.take(MAX_CONTROL_LINE_BYTES)).read_line(&mut line).await.is_err() {
            return;
        }
        let Ok(cmd) = serde_json::from_str::<ControlCmd>(&line) else {
            return;
        };

        let resp = match cmd {
            ControlCmd::QueryInfo => ControlResponse::Info((*info).clone()),
            ControlCmd::QueryStatus => ControlResponse::Status(handler.snapshot().await),
            ControlCmd::QuerySpeed => ControlResponse::Speed(handler.speed().await),
            ControlCmd::Stop => {
                handler.stop().await;
                ControlResponse::Ok
            }
            ControlCmd::Start(spec) => match spec.validate() {
                Ok(()) => match handler.start(*spec).await {
                    Ok(()) => ControlResponse::Ok,
                    Err(e) => {
                        log::error!("failed to start tunnel session: {e:#}");
                        ControlResponse::Err(format!("{e:#}"))
                    }
                },
                Err(e) => {
                    log::warn!("rejected invalid tunnel session spec: {e:#}");
                    ControlResponse::Err(format!("{e:#}"))
                }
            },
        };

        if let Ok(json) = serde_json::to_string(&resp) {
            let _ = writer.write_all(format!("{json}\n").as_bytes()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uid_authorization() {
        assert!(Server::is_uid_authorized(0, None));
        assert!(!Server::is_uid_authorized(501, None));
        assert!(Server::is_uid_authorized(0, Some(501)));
        assert!(Server::is_uid_authorized(501, Some(501)));
        assert!(!Server::is_uid_authorized(502, Some(501)));
    }
}
