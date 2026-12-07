use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::net::lookup_host;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use url::Url;
use wisp_helper_ctl::{ComponentStatus, SessionHandler, SessionNotice, SessionSpec, SessionStatus, TunnelComponent, WireGuardSpec, WstunnelSpec};

use crate::state::StateStore;
use crate::transport::{wireguard, wstunnel};

struct RoutingTarget {
    wg_endpoint: SocketAddr,
    outer_server_ip: Option<IpAddr>,
    local_ws_port: Option<u16>,
    endpoint_display: String,
}

struct ActiveSession {
    cancel: CancellationToken,
    tracker: TaskTracker,
    state: Arc<StateStore>,
    allowed_ips: Vec<String>,
}

impl ActiveSession {
    async fn start(spec: SessionSpec, notices: Arc<std::sync::Mutex<Vec<SessionNotice>>>) -> Result<Self> {
        spec.validate()?;
        wireguard::RoutePlan::check_allowed_ips_against_host(&spec.wireguard.allowed_ips)?;

        let allowed_ips = spec.wireguard.allowed_ips.clone();
        let target = Self::resolve_routing_target(&spec).await?;
        let wg_metrics = Arc::new(wireguard::Metrics::new());
        let state = Arc::new(StateStore::new(wg_metrics.clone()));
        state.init_meta(spec.wstunnel.is_some(), &spec.wireguard.profile_name, &spec.wireguard.address, &target.endpoint_display);

        let cancel = CancellationToken::new();
        let tracker = TaskTracker::new();

        Self::spawn_wstunnel_task(&tracker, spec.wstunnel, target.local_ws_port, state.clone(), cancel.clone());
        Self::spawn_wireguard_task(&tracker, spec.wireguard, &target, wg_metrics, state.clone(), notices, cancel.clone());

        Ok(Self {
            cancel,
            tracker,
            state,
            allowed_ips,
        })
    }

    async fn stop(self) {
        self.cancel.cancel();
        self.tracker.close();

        if tokio::time::timeout(Duration::from_secs(5), self.tracker.wait()).await.is_err() {
            log::warn!("session graceful stop timed out after 5s");
        } else {
            log::info!("active tunnel session stopped cleanly");
        }
    }

    fn status(&self) -> SessionStatus {
        self.state.status()
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    async fn resolve_routing_target(spec: &SessionSpec) -> Result<RoutingTarget> {
        match &spec.wstunnel {
            Some(ws) => {
                let local_port = Self::allocate_ephemeral_udp_port()?;
                let url = Url::parse(ws.server_url.trim()).context("failed to parse wstunnel server_url")?;
                let host = url.host_str().ok_or_else(|| anyhow!("wstunnel server_url missing host"))?;
                let port = url.port_or_known_default().unwrap_or(443);
                let outer_server_ip = Self::resolve_first_ipv4(host, port).await;
                let wg_endpoint = SocketAddr::from(([127, 0, 0, 1], local_port));

                Ok(RoutingTarget {
                    wg_endpoint,
                    outer_server_ip,
                    local_ws_port: Some(local_port),
                    endpoint_display: format!("WS ({})", ws.server_url),
                })
            }
            None => {
                let raw_ep = spec
                    .wireguard
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow!("missing wireguard endpoint in direct UDP mode"))?;
                let wg_endpoint = lookup_host(raw_ep)
                    .await
                    .with_context(|| format!("failed to resolve wireguard endpoint: {raw_ep}"))?
                    .find(|a| a.is_ipv4())
                    .or_else(|| raw_ep.to_socket_addrs().ok().and_then(|mut it| it.next()))
                    .ok_or_else(|| anyhow!("no resolvable IP address for wireguard endpoint: {raw_ep}"))?;

                Ok(RoutingTarget {
                    wg_endpoint,
                    outer_server_ip: Some(wg_endpoint.ip()),
                    local_ws_port: None,
                    endpoint_display: format!("UDP ({raw_ep})"),
                })
            }
        }
    }

    fn spawn_wstunnel_task(tracker: &TaskTracker, ws_spec: Option<WstunnelSpec>, local_port: Option<u16>, state: Arc<StateStore>, cancel: CancellationToken) {
        let (Some(ws), Some(port)) = (ws_spec, local_port) else {
            state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Disabled);
            log::info!("wstunnel disabled, running in direct wireguard UDP mode");
            return;
        };

        let ws_client = wstunnel::Client::new(ws, port);
        tracker.spawn(async move {
            state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Starting);
            state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Running);
            match ws_client.run(cancel.clone()).await {
                Ok(()) => state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Stopped),
                Err(e) => {
                    log::error!("wstunnel client fatal exit: {e}");
                    state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Failed(e.to_string()));
                    cancel.cancel();
                }
            }
        });
    }

    fn spawn_wireguard_task(
        tracker: &TaskTracker,
        wg_spec: WireGuardSpec,
        target: &RoutingTarget,
        metrics: Arc<wireguard::Metrics>,
        state: Arc<StateStore>,
        notices: Arc<std::sync::Mutex<Vec<SessionNotice>>>,
        cancel: CancellationToken,
    ) {
        let profile_name = wg_spec.profile_name.clone();
        let wg_engine = wireguard::Engine::new(wg_spec, target.wg_endpoint, target.outer_server_ip, metrics);
        tracker.spawn(async move {
            state.set_status(TunnelComponent::WireGuard, ComponentStatus::Starting);
            state.set_status(TunnelComponent::WireGuard, ComponentStatus::Running);
            match wg_engine.run(cancel.clone()).await {
                Ok(wireguard::EngineExit::Cancelled) => state.set_status(TunnelComponent::WireGuard, ComponentStatus::Stopped),
                Ok(wireguard::EngineExit::NetworkConflict(reason)) => {
                    state.set_status(TunnelComponent::WireGuard, ComponentStatus::Stopped);
                    if let Ok(mut queue) = notices.lock() {
                        queue.push(SessionNotice { profile_name, reason });
                    }
                    cancel.cancel();
                }
                Err(e) => {
                    log::error!("wireguard engine fatal exit: {e}");
                    state.set_status(TunnelComponent::WireGuard, ComponentStatus::Failed(e.to_string()));
                    cancel.cancel();
                }
            }
        });
    }

    fn allocate_ephemeral_udp_port() -> Result<u16> {
        let sock = UdpSocket::bind("127.0.0.1:0").context("failed to bind 127.0.0.1:0 for ephemeral UDP port")?;
        let port = sock.local_addr().context("failed to read local UDP addr")?.port();
        Ok(port)
    }

    async fn resolve_first_ipv4(host: &str, port: u16) -> Option<IpAddr> {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Some(IpAddr::V4(ip));
        }
        lookup_host((host, port)).await.ok()?.find(|addr| addr.is_ipv4()).map(|addr| addr.ip())
    }
}

/// Manages multiple concurrent tunnel sessions keyed by profile name and implements [`SessionHandler`]
pub struct SessionManager {
    sessions: Mutex<BTreeMap<String, ActiveSession>>,
    notices: Arc<std::sync::Mutex<Vec<SessionNotice>>>,
}

impl SessionManager {
    /// Creates an idle session manager with no active tunnels
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(BTreeMap::new()),
            notices: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }
}

impl SessionHandler for SessionManager {
    async fn start(&self, spec: SessionSpec) -> Result<()> {
        let profile_name = spec.wireguard.profile_name.clone();
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, session| !session.is_cancelled());

        for (existing_name, session) in guard.iter() {
            if existing_name == &profile_name {
                continue;
            }
            if let Some((ex_cidr, inc_cidr)) = wireguard::RoutePlan::find_allowed_ips_overlap(&session.allowed_ips, &spec.wireguard.allowed_ips) {
                return Err(anyhow!("route conflict with active tunnel '{existing_name}': {inc_cidr} overlaps {ex_cidr}"));
            }
        }

        if let Some(prev) = guard.remove(&profile_name) {
            prev.stop().await;
        }

        let started = ActiveSession::start(spec, Arc::clone(&self.notices)).await?;
        guard.insert(profile_name, started);
        Ok(())
    }

    async fn stop(&self, profile_name: &str) {
        let removed = self.sessions.lock().await.remove(profile_name);
        if let Some(session) = removed {
            session.stop().await;
        }
    }

    async fn stop_all(&self) {
        let drained: Vec<ActiveSession> = {
            let mut guard = self.sessions.lock().await;
            std::mem::take(&mut *guard).into_values().collect()
        };
        for session in drained {
            session.stop().await;
        }
    }

    async fn active_sessions(&self) -> Vec<SessionStatus> {
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, session| !session.is_cancelled());
        guard.values().map(ActiveSession::status).collect()
    }

    async fn drain_notices(&self) -> Vec<SessionNotice> {
        self.notices.lock().map_or_else(|_| Vec::new(), |mut queue| std::mem::take(&mut *queue))
    }
}
