use std::future::Future;
use std::sync::Arc;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::owner::OwnerPrincipal;
use crate::protocol::{ControlCmd, ControlResponse};
use crate::{SessionNotice, SessionSpec, SessionStatus};

const MAX_CONTROL_LINE_BYTES: u64 = 64 * 1024;

/// Server-side IPC transport port owned by [`Server`]
pub(crate) trait Transport: Send {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn addr(&self) -> &str;
    fn accept(&mut self) -> impl Future<Output = Result<Self::Stream>> + Send;
}

/// Tunnel session lifecycle contract implemented by the helper daemon and driven by [`Server`]
pub trait SessionHandler: Send + Sync + 'static {
    /// Starts or replaces the tunnel session identified by `spec.wireguard.profile_name`
    fn start(&self, spec: SessionSpec) -> impl Future<Output = Result<()>> + Send;
    /// Stops a single tunnel session identified by `profile_name`
    fn stop(&self, profile_name: &str) -> impl Future<Output = ()> + Send;
    /// Stops all active tunnel sessions and releases tunnel interfaces and routes
    fn stop_all(&self) -> impl Future<Output = ()> + Send;
    /// Returns statuses for all active tunnel sessions
    fn active_sessions(&self) -> impl Future<Output = Vec<SessionStatus>> + Send;
    /// Drains pending auto-disconnect notices emitted by stopped sessions
    fn drain_notices(&self) -> impl Future<Output = Vec<SessionNotice>> + Send {
        std::future::ready(Vec::new())
    }
}

/// Async control-plane server that dispatches client requests until the caller's shutdown future completes
pub struct Server {
    version: String,
    allowed_owner: Option<OwnerPrincipal>,
}

impl Server {
    /// Creates a control-plane server reporting `version` to connected clients
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            allowed_owner: None,
        }
    }

    /// Restricts non-privileged control access to the specified local owner principal
    pub fn with_allowed_owner(mut self, owner: OwnerPrincipal) -> Self {
        self.allowed_owner = Some(owner);
        self
    }

    pub(crate) fn allowed_owner(&self) -> Option<&OwnerPrincipal> {
        self.allowed_owner.as_ref()
    }

    pub(crate) async fn serve_with<T, H, F>(self, mut transport: T, handler: H, shutdown: F) -> Result<()>
    where
        T: Transport,
        H: SessionHandler,
        F: Future<Output = ()> + Send,
    {
        let shared_handler = Arc::new(handler);
        let version: Arc<str> = Arc::from(self.version);
        tokio::pin!(shutdown);

        log::info!("wisp helper server started, version={}, addr={}, allowed_owner={:?}", version, transport.addr(), self.allowed_owner);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    log::info!("shutdown signal received, stopping helper server");
                    break;
                }
                res = transport.accept() => {
                    match res {
                        Ok(stream) => {
                            let h = shared_handler.clone();
                            let v = version.clone();
                            tokio::spawn(async move {
                                Self::dispatch_connection(stream, h, v).await;
                            });
                        }
                        Err(e) => log::warn!("failed to accept control client: {e}"),
                    }
                }
            }
        }

        shared_handler.stop_all().await;
        log::info!("wisp helper server exited cleanly");
        Ok(())
    }

    async fn dispatch_connection<S, H>(stream: S, handler: Arc<H>, version: Arc<str>)
    where
        S: AsyncRead + AsyncWrite + Unpin,
        H: SessionHandler,
    {
        let (reader, mut writer) = tokio::io::split(stream);
        let mut line = String::new();
        if BufReader::new(reader.take(MAX_CONTROL_LINE_BYTES)).read_line(&mut line).await.is_err() {
            return;
        }
        let Ok(cmd) = serde_json::from_str::<ControlCmd>(&line) else {
            return;
        };

        let resp = match cmd {
            ControlCmd::QueryVersion => ControlResponse::Version(version.to_string()),
            ControlCmd::QueryStatus => ControlResponse::Status(handler.active_sessions().await),
            ControlCmd::DrainNotices => ControlResponse::Notices(handler.drain_notices().await),
            ControlCmd::Stop(profile_name) => {
                handler.stop(&profile_name).await;
                ControlResponse::Ok
            }
            ControlCmd::StopAll => {
                handler.stop_all().await;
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
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::DuplexStream;
    use tokio::sync::{mpsc, oneshot};

    use super::*;
    use crate::{ConnectionState, TrafficSpeed, WireGuardSpec};

    struct MemoryTransport {
        incoming: mpsc::Receiver<DuplexStream>,
    }

    impl Transport for MemoryTransport {
        type Stream = DuplexStream;

        fn addr(&self) -> &str {
            "memory://control"
        }

        async fn accept(&mut self) -> Result<Self::Stream> {
            self.incoming.recv().await.ok_or_else(|| anyhow::anyhow!("transport closed"))
        }
    }

    struct StubHandler {
        stops: Arc<AtomicUsize>,
    }

    impl SessionHandler for StubHandler {
        async fn start(&self, _spec: SessionSpec) -> Result<()> {
            Ok(())
        }

        async fn stop(&self, _profile_name: &str) {
            self.stops.fetch_add(1, Ordering::SeqCst);
        }

        async fn stop_all(&self) {
            self.stops.fetch_add(1, Ordering::SeqCst);
        }

        async fn active_sessions(&self) -> Vec<SessionStatus> {
            vec![SessionStatus {
                tunnel_ip: String::from("10.0.0.2"),
                profile_name: String::from("home"),
                endpoint_display: String::from("UDP (example.com:51820)"),
                wstunnel_enabled: false,
                connection_state: ConnectionState::Connected,
                speed: TrafficSpeed { tx_bps: 7, rx_bps: 9 },
                tx_bytes: 0,
                rx_bytes: 0,
                last_handshake_secs: None,
                components: BTreeMap::new(),
            }]
        }
    }

    async fn exchange(tx: &mpsc::Sender<DuplexStream>, cmd: &ControlCmd) -> ControlResponse {
        let (mut client_side, server_side) = tokio::io::duplex(4096);
        tx.send(server_side).await.unwrap();

        let payload = serde_json::to_string(cmd).unwrap();
        client_side.write_all(format!("{payload}\n").as_bytes()).await.unwrap();

        let mut line = String::new();
        BufReader::new(client_side).read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }

    #[tokio::test]
    async fn test_server_dispatch_and_graceful_shutdown() {
        let (conn_tx, conn_rx) = mpsc::channel(8);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let stops = Arc::new(AtomicUsize::new(0));

        let server = Server::new("2.0.0");
        let handler = StubHandler { stops: stops.clone() };
        let task = tokio::spawn(server.serve_with(MemoryTransport { incoming: conn_rx }, handler, async move {
            let _ = shutdown_rx.await;
        }));

        let version = exchange(&conn_tx, &ControlCmd::QueryVersion).await.into_version();
        assert_eq!(version.as_deref(), Some("2.0.0"));

        let sessions = exchange(&conn_tx, &ControlCmd::QueryStatus).await.into_sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].profile_name, "home");
        assert_eq!(sessions[0].speed, TrafficSpeed { tx_bps: 7, rx_bps: 9 });

        let bad_spec = SessionSpec {
            wireguard: WireGuardSpec {
                profile_name: String::from("bad"),
                private_key: String::new(),
                preshared_key: None,
                peer_public_key: String::new(),
                endpoint: None,
                mtu: 1280,
                address: String::from("bad"),
                netmask: String::from("255.255.255.0"),
                dns: Vec::new(),
                allowed_ips: Vec::new(),
                persistent_keepalive: None,
            },
            wstunnel: None,
        };
        let start_resp = exchange(&conn_tx, &ControlCmd::Start(Box::new(bad_spec))).await;
        assert!(start_resp.into_ack().is_err());

        let _ = shutdown_tx.send(());
        task.await.unwrap().unwrap();
        assert_eq!(stops.load(Ordering::SeqCst), 1);
    }
}
