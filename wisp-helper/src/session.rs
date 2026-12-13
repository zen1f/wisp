use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::net::lookup_host;
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use url::Url;
use wisp_helper_ctl::{ComponentStatus, SessionHandler, SessionNotice, SessionNoticeKind, SessionSpec, SessionStatus, TunnelComponent};

use crate::state::StateStore;
use crate::transport::{wireguard, wstunnel};

const NETWORK_DEBOUNCE: Duration = Duration::from_millis(300);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_BACKOFF_SECS: [u64; 4] = [1, 2, 4, 15];

#[derive(Debug, Clone, PartialEq, Eq)]
struct NetworkSnapshot {
    addrs: Vec<wireguard::HostInterfaceAddr>,
    default_gateway: Option<String>,
}

struct RoutingTarget {
    wg_endpoint: SocketAddr,
    local_ws_port: Option<u16>,
    outer_server_ip: Option<IpAddr>,
}

struct ActiveSession {
    state: Arc<StateStore>,
    net_tx: mpsc::UnboundedSender<bool>,
    tracker: TaskTracker,
    allowed_ips: Vec<String>,
    session_cancel: CancellationToken,
}

/// Manages multiple concurrent tunnel sessions keyed by profile name and implements [`SessionHandler`]
pub struct SessionManager {
    notices: Arc<std::sync::Mutex<Vec<SessionNotice>>>,
    sessions: Arc<Mutex<BTreeMap<String, ActiveSession>>>,
    active_tuns: Arc<RwLock<BTreeSet<String>>>,
    monitor_cancel: CancellationToken,
}

impl SessionManager {
    /// Creates an idle session manager with a single shared host-network watcher task
    pub fn new() -> Self {
        let notices = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sessions = Arc::new(Mutex::new(BTreeMap::new()));
        let active_tuns = Arc::new(RwLock::new(BTreeSet::new()));
        let monitor_cancel = CancellationToken::new();

        if tokio::runtime::Handle::try_current().is_ok() {
            let watched_sessions = Arc::clone(&sessions);
            let watched_tuns = Arc::clone(&active_tuns);
            let cancel = monitor_cancel.clone();
            tokio::spawn(async move {
                run_network_watcher(watched_sessions, watched_tuns, cancel).await;
            });
        }

        Self {
            notices,
            sessions,
            active_tuns,
            monitor_cancel,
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

        let started = ActiveSession::start(spec, Arc::clone(&self.notices), Arc::clone(&self.active_tuns))?;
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
        let drained = self.notices.lock().map_or_else(|_| Vec::new(), |mut queue| std::mem::take(&mut *queue));
        if !drained.is_empty() {
            log::debug!("drained {} pending session notices", drained.len());
        }
        drained
    }
}

impl Drop for SessionManager {
    fn drop(&mut self) {
        self.monitor_cancel.cancel();
    }
}

impl ActiveSession {
    fn start(spec: SessionSpec, notices: Arc<std::sync::Mutex<Vec<SessionNotice>>>, active_tuns: Arc<RwLock<BTreeSet<String>>>) -> Result<Self> {
        spec.validate()?;
        let excluded_tuns = active_tuns.read().map_or_else(|_| BTreeSet::new(), |guard| guard.clone());
        let host_addrs = wireguard::RoutePlan::snapshot_host_ipv4_addrs(&excluded_tuns)?;
        wireguard::RoutePlan::check_allowed_ips_against_addrs(&spec.wireguard.allowed_ips, &host_addrs)?;

        let allowed_ips = spec.wireguard.allowed_ips.clone();
        let endpoint_display = format_endpoint_display(&spec)?;
        let wg_metrics = Arc::new(wireguard::Metrics::new());
        let state = Arc::new(StateStore::new(Arc::clone(&wg_metrics), notices));
        state.init_meta(spec.wstunnel.is_some(), &spec.wireguard.profile_name, &spec.wireguard.address, &endpoint_display);

        let session_cancel = CancellationToken::new();
        let tracker = TaskTracker::new();
        let (net_tx, net_rx) = mpsc::unbounded_channel();

        let sup_state = Arc::clone(&state);
        let sup_cancel = session_cancel.clone();
        tracker.spawn(async move {
            run_supervisor(spec, wg_metrics, sup_state, active_tuns, net_rx, sup_cancel).await;
        });

        Ok(Self {
            state,
            net_tx,
            tracker,
            allowed_ips,
            session_cancel,
        })
    }

    fn on_network_change(&self, has_gateway: bool) {
        let _ = self.net_tx.send(has_gateway);
    }

    async fn stop(self) {
        self.session_cancel.cancel();
        self.tracker.close();

        if tokio::time::timeout(STOP_TIMEOUT, self.tracker.wait()).await.is_err() {
            log::warn!("session graceful stop timed out after 5s");
        } else {
            log::info!("active tunnel session stopped cleanly");
        }
    }

    async fn stop_with_conflict(self, reason: String) {
        self.state.emit_terminal_notice(SessionNoticeKind::NetworkConflict, reason);
        self.stop().await;
    }

    fn status(&self) -> SessionStatus {
        self.state.status()
    }

    fn is_cancelled(&self) -> bool {
        self.session_cancel.is_cancelled()
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

async fn run_network_watcher(sessions: Arc<Mutex<BTreeMap<String, ActiveSession>>>, active_tuns: Arc<RwLock<BTreeSet<String>>>, cancel: CancellationToken) {
    let watcher = match wireguard::HostAddrWatcher::open() {
        Ok(watcher) => watcher,
        Err(err) => {
            log::warn!("host address watcher unavailable, continuing without network monitoring: {err:#}");
            return;
        }
    };

    let mut last = capture_network_snapshot(&active_tuns);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            res = watcher.wait_change() => {
                if let Err(err) = res {
                    log::warn!("host address watcher failed, stopping network monitoring: {err:#}");
                    return;
                }
            }
        }

        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(NETWORK_DEBOUNCE) => {}
        }

        let current = capture_network_snapshot(&active_tuns);
        if current == last {
            continue;
        }
        last = current;

        let has_gateway = last.default_gateway.is_some();
        let mut conflicted = Vec::new();
        {
            let mut guard = sessions.lock().await;
            guard.retain(|_, session| !session.is_cancelled());
            let names: Vec<String> = guard.keys().cloned().collect();
            for name in names {
                let Some(session) = guard.get(&name) else {
                    continue;
                };
                match wireguard::RoutePlan::check_allowed_ips_against_addrs(&session.allowed_ips, &last.addrs) {
                    Ok(()) => {
                        log::info!("host network changed, notifying session '{name}' to reconnect, has_gateway={has_gateway}");
                        session.on_network_change(has_gateway);
                    }
                    Err(err) => {
                        let reason = format!("{err:#}");
                        log::warn!("host network changed into tunnel subnet, auto-stopping '{name}': {reason}");
                        if let Some(removed) = guard.remove(&name) {
                            conflicted.push((removed, reason));
                        }
                    }
                }
            }
        }

        for (session, reason) in conflicted {
            session.stop_with_conflict(reason).await;
        }
    }
}

async fn run_supervisor(
    spec: SessionSpec,
    wg_metrics: Arc<wireguard::Metrics>,
    state: Arc<StateStore>,
    active_tuns: Arc<RwLock<BTreeSet<String>>>,
    mut net_rx: mpsc::UnboundedReceiver<bool>,
    session_cancel: CancellationToken,
) {
    let profile_name = spec.wireguard.profile_name.clone();
    let mut has_gateway = wireguard::RoutePlan::default_gateway_key().is_some();
    let mut retry_index = 0usize;

    loop {
        if session_cancel.is_cancelled() {
            break;
        }

        if !has_gateway {
            set_reconnecting_components(&state, spec.wstunnel.is_some());
            if !wait_for_gateway(&session_cancel, &mut net_rx).await {
                break;
            }
            has_gateway = true;
            retry_index = 0;
        }

        let target = match resolve_routing_target(&spec).await {
            Ok(target) => target,
            Err(err) => {
                let reason = format!("{err:#}");
                log::warn!("failed to resolve routing target for '{profile_name}', retrying: {reason}");
                set_reconnecting_components(&state, spec.wstunnel.is_some());
                state.mark_reconnecting(reason);
                let backoff = next_backoff(&mut retry_index);
                if !wait_backoff_or_network(backoff, &session_cancel, &mut net_rx, &mut has_gateway).await {
                    break;
                }
                continue;
            }
        };

        let attempt_cancel = session_cancel.child_token();
        let attempt_tracker = TaskTracker::new();
        let handshake_notify = Arc::new(Notify::new());

        let mut ws_exit_rx = spawn_wstunnel_attempt(&attempt_tracker, spec.wstunnel.clone(), target.local_ws_port, &state, attempt_cancel.clone());
        let mut wg_exit_rx = spawn_wireguard_attempt(
            &attempt_tracker,
            spec.wireguard.clone(),
            &target,
            Arc::clone(&wg_metrics),
            Arc::clone(&active_tuns),
            Arc::clone(&handshake_notify),
            &state,
            attempt_cancel.clone(),
        );

        let mut connected_in_attempt = false;
        let restart_backoff = loop {
            tokio::select! {
                _ = session_cancel.cancelled() => {
                    stop_attempt(&attempt_cancel, &attempt_tracker).await;
                    return;
                }
                _ = wait_handshake(&handshake_notify, connected_in_attempt) => {
                    connected_in_attempt = true;
                    retry_index = 0;
                    state.set_status(TunnelComponent::WireGuard, ComponentStatus::Running);
                    if spec.wstunnel.is_some() {
                        state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Running);
                    }
                    state.mark_connected();
                }
                Some(next_gw) = net_rx.recv() => {
                    has_gateway = drain_latest_gateway(&mut net_rx, next_gw);
                    retry_index = 0;
                    stop_attempt(&attempt_cancel, &attempt_tracker).await;
                    set_reconnecting_components(&state, spec.wstunnel.is_some());
                    state.mark_reconnecting("host network changed");
                    break None;
                }
                ws_res = wait_oneshot(&mut ws_exit_rx) => {
                    stop_attempt(&attempt_cancel, &attempt_tracker).await;
                    if session_cancel.is_cancelled() {
                        return;
                    }
                    let reason = match ws_res {
                        Ok(Ok(())) => String::from("wstunnel client exited unexpectedly"),
                        Ok(Err(err)) => format!("{err:#}"),
                        Err(_) => String::from("wstunnel task aborted unexpectedly"),
                    };
                    log::warn!("wstunnel attempt ended for '{profile_name}', reconnecting: {reason}");
                    set_reconnecting_components(&state, true);
                    state.mark_reconnecting(reason);
                    break Some(next_backoff(&mut retry_index));
                }
                wg_res = &mut wg_exit_rx => {
                    stop_attempt(&attempt_cancel, &attempt_tracker).await;
                    if session_cancel.is_cancelled() {
                        return;
                    }
                    match wg_res {
                        Ok(Ok(wireguard::EngineExit::Cancelled)) => return,
                        Ok(Ok(wireguard::EngineExit::Expired)) => {
                            log::warn!("wireguard handshake expired for '{profile_name}', reconnecting");
                            set_reconnecting_components(&state, spec.wstunnel.is_some());
                            state.mark_reconnecting("WireGuard handshake expired");
                            break Some(next_backoff(&mut retry_index));
                        }
                        Ok(Err(err)) => {
                            let reason = format!("{err:#}");
                            log::error!("wireguard engine fatal exit for '{profile_name}': {reason}");
                            state.set_status(TunnelComponent::WireGuard, ComponentStatus::Failed(reason.clone()));
                            state.emit_terminal_notice(SessionNoticeKind::SessionFailed, reason);
                            session_cancel.cancel();
                            return;
                        }
                        Err(_) => {
                            let reason = String::from("wireguard task aborted unexpectedly");
                            log::error!("{reason} for '{profile_name}'");
                            state.set_status(TunnelComponent::WireGuard, ComponentStatus::Failed(reason.clone()));
                            state.emit_terminal_notice(SessionNoticeKind::SessionFailed, reason);
                            session_cancel.cancel();
                            return;
                        }
                    }
                }
            }
        };

        if let Some(backoff) = restart_backoff
            && !wait_backoff_or_network(backoff, &session_cancel, &mut net_rx, &mut has_gateway).await
        {
            break;
        }
    }

    state.set_status(TunnelComponent::WireGuard, ComponentStatus::Stopped);
    if spec.wstunnel.is_some() {
        state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Stopped);
    }
}

fn spawn_wstunnel_attempt(
    tracker: &TaskTracker,
    ws_spec: Option<wisp_helper_ctl::WstunnelSpec>,
    local_port: Option<u16>,
    state: &StateStore,
    cancel: CancellationToken,
) -> Option<oneshot::Receiver<Result<()>>> {
    let (Some(ws), Some(port)) = (ws_spec, local_port) else {
        state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Disabled);
        log::info!("wstunnel disabled, running in direct wireguard UDP mode");
        return None;
    };

    state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Starting);
    let (tx, rx) = oneshot::channel();
    let ws_client = wstunnel::Client::new(ws, port);
    tracker.spawn(async move {
        let res = ws_client.run(cancel).await;
        let _ = tx.send(res);
    });
    Some(rx)
}

#[allow(clippy::too_many_arguments)]
fn spawn_wireguard_attempt(
    tracker: &TaskTracker,
    wg_spec: wisp_helper_ctl::WireGuardSpec,
    target: &RoutingTarget,
    metrics: Arc<wireguard::Metrics>,
    active_tuns: Arc<RwLock<BTreeSet<String>>>,
    handshake_notify: Arc<Notify>,
    state: &StateStore,
    cancel: CancellationToken,
) -> oneshot::Receiver<Result<wireguard::EngineExit>> {
    state.set_status(TunnelComponent::WireGuard, ComponentStatus::Starting);
    let (tx, rx) = oneshot::channel();
    let wg_engine = wireguard::Engine::new(wg_spec, target.wg_endpoint, target.outer_server_ip, metrics, active_tuns, handshake_notify);
    tracker.spawn(async move {
        let res = wg_engine.run(cancel).await;
        let _ = tx.send(res);
    });
    rx
}

async fn stop_attempt(cancel: &CancellationToken, tracker: &TaskTracker) {
    cancel.cancel();
    tracker.close();
    if tokio::time::timeout(STOP_TIMEOUT, tracker.wait()).await.is_err() {
        log::warn!("transport attempt stop timed out after 5s");
    }
}

fn set_reconnecting_components(state: &StateStore, wstunnel_enabled: bool) {
    state.set_status(TunnelComponent::WireGuard, ComponentStatus::Reconnecting);
    if wstunnel_enabled {
        state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Reconnecting);
    }
}

fn capture_network_snapshot(active_tuns: &RwLock<BTreeSet<String>>) -> NetworkSnapshot {
    let excluded = active_tuns.read().map_or_else(|_| BTreeSet::new(), |guard| guard.clone());
    let addrs = wireguard::RoutePlan::snapshot_host_ipv4_addrs(&excluded).unwrap_or_default();
    let default_gateway = wireguard::RoutePlan::default_gateway_key();
    NetworkSnapshot { addrs, default_gateway }
}

fn format_endpoint_display(spec: &SessionSpec) -> Result<String> {
    if let Some(ws) = &spec.wstunnel {
        return Ok(format!("WS ({})", ws.server_url));
    }
    let raw_ep =
        spec.wireguard.endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("missing wireguard endpoint in direct UDP mode"))?;
    Ok(format!("UDP ({raw_ep})"))
}

async fn resolve_routing_target(spec: &SessionSpec) -> Result<RoutingTarget> {
    if let Some(ws) = &spec.wstunnel {
        let local_port = allocate_ephemeral_udp_port()?;
        let url = Url::parse(ws.server_url.trim()).context("failed to parse wstunnel server_url")?;
        let host = url.host_str().ok_or_else(|| anyhow!("wstunnel server_url missing host"))?;
        let port = url.port_or_known_default().unwrap_or(443);
        let outer_server_ip = resolve_first_ipv4(host, port).await;
        let wg_endpoint = SocketAddr::from(([127, 0, 0, 1], local_port));

        return Ok(RoutingTarget {
            wg_endpoint,
            outer_server_ip,
            local_ws_port: Some(local_port),
        });
    }

    let raw_ep =
        spec.wireguard.endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("missing wireguard endpoint in direct UDP mode"))?;
    let wg_endpoint = lookup_host(raw_ep)
        .await
        .with_context(|| format!("failed to resolve wireguard endpoint: {raw_ep}"))?
        .find(|a| a.is_ipv4())
        .or_else(|| raw_ep.to_socket_addrs().ok().and_then(|mut it| it.next()))
        .ok_or_else(|| anyhow!("no resolvable IP address for wireguard endpoint: {raw_ep}"))?;

    Ok(RoutingTarget {
        wg_endpoint,
        local_ws_port: None,
        outer_server_ip: Some(wg_endpoint.ip()),
    })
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

fn next_backoff(retry_index: &mut usize) -> Duration {
    let idx = (*retry_index).min(RETRY_BACKOFF_SECS.len() - 1);
    *retry_index = retry_index.saturating_add(1);
    Duration::from_secs(RETRY_BACKOFF_SECS[idx])
}

fn drain_latest_gateway(net_rx: &mut mpsc::UnboundedReceiver<bool>, initial: bool) -> bool {
    let mut latest = initial;
    while let Ok(next) = net_rx.try_recv() {
        latest = next;
    }
    latest
}

async fn wait_for_gateway(cancel: &CancellationToken, net_rx: &mut mpsc::UnboundedReceiver<bool>) -> bool {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return false,
            msg = net_rx.recv() => {
                let Some(initial) = msg else {
                    return false;
                };
                if drain_latest_gateway(net_rx, initial) {
                    return true;
                }
            }
        }
    }
}

async fn wait_backoff_or_network(backoff: Duration, cancel: &CancellationToken, net_rx: &mut mpsc::UnboundedReceiver<bool>, has_gateway: &mut bool) -> bool {
    tokio::select! {
        _ = cancel.cancelled() => false,
        _ = tokio::time::sleep(backoff) => true,
        msg = net_rx.recv() => {
            let Some(initial) = msg else {
                return false;
            };
            *has_gateway = drain_latest_gateway(net_rx, initial);
            true
        }
    }
}

async fn wait_handshake(notify: &Notify, already_connected: bool) {
    if already_connected {
        std::future::pending::<()>().await;
    } else {
        notify.notified().await;
    }
}

async fn wait_oneshot<T>(rx: &mut Option<oneshot::Receiver<T>>) -> std::result::Result<T, oneshot::error::RecvError> {
    match rx {
        Some(receiver) => receiver.await,
        None => std::future::pending().await,
    }
}
