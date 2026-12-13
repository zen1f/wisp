mod route;
mod tun;

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use wisp_helper_ctl::WireGuardSpec;

use self::route::TunnelRoutes;
pub(crate) use self::route::{HostAddrWatcher, HostInterfaceAddr, RoutePlan};
use self::tun::{TunConfig, TunDevice};

const MAX_PKT: usize = 65535;

/// Clean termination reason returned by [`Engine::run`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineExit {
    /// Stopped normally due to cancellation
    Cancelled,
    /// WireGuard session expired after repeated handshake timeouts
    Expired,
}

/// Lock-free atomic WireGuard transport counters updated by [`Engine`] and read by state reporting
pub struct Metrics {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_bps: AtomicU64,
    rx_bps: AtomicU64,
    last_handshake_secs: AtomicI64,
}

/// WireGuard data-plane engine bridging the OS TUN interface with an encrypted UDP socket
pub struct Engine {
    spec: WireGuardSpec,
    metrics: Arc<Metrics>,
    active_tuns: Arc<RwLock<BTreeSet<String>>>,
    handshake_notify: Arc<Notify>,

    outer_server_ip: Option<IpAddr>,
    target_endpoint: SocketAddr,
}

struct TunRegistration {
    name: String,
    active_tuns: Arc<RwLock<BTreeSet<String>>>,
}

impl Engine {
    /// Creates a WireGuard engine targeting `target_endpoint`
    pub fn new(
        spec: WireGuardSpec,
        target_endpoint: SocketAddr,
        outer_server_ip: Option<IpAddr>,
        metrics: Arc<Metrics>,
        active_tuns: Arc<RwLock<BTreeSet<String>>>,
        handshake_notify: Arc<Notify>,
    ) -> Self {
        Self {
            spec,
            metrics,
            active_tuns,
            outer_server_ip,
            target_endpoint,
            handshake_notify,
        }
    }

    /// Runs the TUN and UDP packet loop along with protocol and speed timers until cancelled, expired, or a fatal I/O error occurs
    pub async fn run(&self, cancel: CancellationToken) -> Result<EngineExit> {
        let mut tunn = self.build_tunn()?;
        let tun_cfg = TunConfig::try_from(&self.spec)?;
        let route_plan = RoutePlan::from_allowed_ips(&self.spec.allowed_ips, self.outer_server_ip)?;

        // Declared before `tun_dev` so `tun_dev` drops and removes the OS interface before unregistering its name
        let mut _tun_reg = None;
        let tun_dev = TunDevice::open(&tun_cfg)?;
        _tun_reg = Some(TunRegistration::register(Arc::clone(&self.active_tuns), tun_dev.interface().name().to_owned()));
        let _routes = TunnelRoutes::install(tun_dev.interface(), &route_plan)?;

        let bind_addr = if self.target_endpoint.ip().is_loopback() {
            "127.0.0.1:0"
        } else if self.target_endpoint.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };

        let udp = UdpSocket::bind(bind_addr).await.with_context(|| format!("failed to bind local UDP socket on {bind_addr}"))?;
        udp.connect(self.target_endpoint).await.with_context(|| format!("failed to connect UDP endpoint {}", self.target_endpoint))?;

        log::info!("wireguard engine started, target={}", self.target_endpoint);

        let mut tun_buf = vec![0u8; MAX_PKT];
        let mut udp_buf = vec![0u8; MAX_PKT];
        let mut enc_buf = vec![0u8; MAX_PKT];
        let mut dec_buf = vec![0u8; MAX_PKT];
        let mut timer = tokio::time::interval(Duration::from_millis(250));
        let mut last_speed_at = Instant::now();
        let mut last_tx = self.metrics.tx_bytes();
        let mut last_rx = self.metrics.rx_bytes();
        let mut handshake_notified = false;

        // Proactively initiate the first handshake on startup rather than waiting for outbound traffic
        if let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut enc_buf, false)
            && let Ok(sent) = udp.send(pkt).await
        {
            self.metrics.record_tx(sent as u64);
            log::debug!("sent initial wireguard handshake initiation, bytes={sent}");
        }

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    log::info!("wireguard engine cancelled, releasing tun device and routes");
                    return Ok(EngineExit::Cancelled);
                }
                r = tun_dev.recv(&mut tun_buf) => {
                    let n = match r {
                        Ok(n) if n > 0 => n,
                        Ok(_) => continue,
                        Err(e) => return Err(anyhow!("failed to read from tun device: {e}")),
                    };
                    match tunn.encapsulate(&tun_buf[..n], &mut enc_buf) {
                        TunnResult::WriteToNetwork(pkt) => {
                            if udp.send(pkt).await.is_ok() {
                                self.metrics.record_tx(pkt.len() as u64);
                            }
                        }
                        TunnResult::Err(e) => {
                            log::debug!("ignored boringtun encapsulate error, err={e:?}");
                        }
                        _ => {}
                    }
                }
                r = udp.recv(&mut udp_buf) => {
                    let n = match r {
                        Ok(n) if n > 0 => n,
                        Ok(_) => continue,
                        Err(e) => {
                            // Local wstunnel may not be bound yet during startup, yielding transient ECONNREFUSED
                            log::warn!("transient UDP receive error, retrying: {e}");
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            continue;
                        }
                    };
                    self.metrics.record_rx(n as u64);
                    match tunn.decapsulate(None, &udp_buf[..n], &mut dec_buf) {
                        TunnResult::WriteToTunnelV4(pkt, _) | TunnResult::WriteToTunnelV6(pkt, _) => {
                            let _ = tun_dev.send(pkt).await;
                        }
                        TunnResult::WriteToNetwork(pkt) => {
                            if udp.send(pkt).await.is_ok() {
                                self.metrics.record_tx(pkt.len() as u64);
                            }
                            while let TunnResult::WriteToNetwork(next) = tunn.decapsulate(None, &[], &mut dec_buf) {
                                if udp.send(next).await.is_ok() {
                                    self.metrics.record_tx(next.len() as u64);
                                }
                            }
                        }
                        TunnResult::Err(e) => {
                            log::debug!("ignored boringtun decapsulate error, err={e:?}");
                        }
                        _ => {}
                    }
                    let hs = tunn.time_since_last_handshake();
                    self.metrics.record_handshake(hs.map(|d| d.as_secs()));
                    if !handshake_notified && hs.is_some() {
                        handshake_notified = true;
                        self.handshake_notify.notify_one();
                    }
                }
                _ = timer.tick() => {
                    match tunn.update_timers(&mut enc_buf) {
                        TunnResult::WriteToNetwork(pkt) => {
                            if udp.send(pkt).await.is_ok() {
                                self.metrics.record_tx(pkt.len() as u64);
                            }
                        }
                        TunnResult::Err(WireGuardError::ConnectionExpired) => {
                            log::warn!("wireguard session expired, requesting reconnect");
                            return Ok(EngineExit::Expired);
                        }
                        TunnResult::Err(e) => {
                            log::warn!("wireguard session timer error, err={e:?}");
                        }
                        _ => {}
                    }
                    let hs = tunn.time_since_last_handshake();
                    self.metrics.record_handshake(hs.map(|d| d.as_secs()));
                    if hs.is_none()
                        && let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut enc_buf, false)
                        && udp.send(pkt).await.is_ok()
                    {
                        self.metrics.record_tx(pkt.len() as u64);
                    }
                    let elapsed = last_speed_at.elapsed();
                    if elapsed >= Duration::from_secs(1) {
                        let now_tx = self.metrics.tx_bytes();
                        let now_rx = self.metrics.rx_bytes();
                        let secs = elapsed.as_secs_f64();
                        let tx_bps = (now_tx.saturating_sub(last_tx) as f64 / secs).round() as u64;
                        let rx_bps = (now_rx.saturating_sub(last_rx) as f64 / secs).round() as u64;
                        self.metrics.record_speed(tx_bps, rx_bps);
                        last_tx = now_tx;
                        last_rx = now_rx;
                        last_speed_at = Instant::now();
                    }
                }
            }
        }
    }

    fn build_tunn(&self) -> Result<Tunn> {
        let priv_vec = B64.decode(self.spec.private_key.trim()).context("invalid base64 in wireguard client private_key")?;
        let priv_key: [u8; 32] = priv_vec.as_slice().try_into().context("wireguard client private_key must be 32 bytes")?;

        let pub_vec = B64.decode(self.spec.peer_public_key.trim()).context("invalid base64 in wireguard peer_public_key")?;
        let pub_key: [u8; 32] = pub_vec.as_slice().try_into().context("wireguard peer_public_key must be 32 bytes")?;

        let psk = match &self.spec.preshared_key {
            Some(s) if !s.trim().is_empty() => {
                let psk_vec = B64.decode(s.trim()).context("invalid base64 in wireguard preshared_key")?;
                let arr: [u8; 32] = psk_vec.as_slice().try_into().context("wireguard preshared_key must be 32 bytes")?;
                Some(arr)
            }
            _ => None,
        };

        Ok(Tunn::new(StaticSecret::from(priv_key), PublicKey::from(pub_key), psk, self.spec.persistent_keepalive, 0, None))
    }
}

impl Metrics {
    /// Creates zero-initialized transport counters
    pub fn new() -> Self {
        Self {
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bps: AtomicU64::new(0),
            rx_bps: AtomicU64::new(0),
            last_handshake_secs: AtomicI64::new(-1),
        }
    }

    /// Accumulates encrypted bytes transmitted over UDP
    pub fn record_tx(&self, bytes: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Accumulates encrypted bytes received over UDP
    pub fn record_rx(&self, bytes: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Stores upload and download transfer rates in bytes per second for the latest sampling window
    pub fn record_speed(&self, tx_bps: u64, rx_bps: u64) {
        self.tx_bps.store(tx_bps, Ordering::Relaxed);
        self.rx_bps.store(rx_bps, Ordering::Relaxed);
    }

    /// Records elapsed seconds since the most recent completed handshake
    pub fn record_handshake(&self, secs: Option<u64>) {
        let val = secs.map(|s| s as i64).unwrap_or(-1);
        self.last_handshake_secs.store(val, Ordering::Relaxed);
    }

    /// Returns cumulative transmitted bytes
    pub fn tx_bytes(&self) -> u64 {
        self.tx_bytes.load(Ordering::Relaxed)
    }

    /// Returns cumulative received bytes
    pub fn rx_bytes(&self) -> u64 {
        self.rx_bytes.load(Ordering::Relaxed)
    }

    /// Returns latest sampled upload rate in bytes per second
    pub fn tx_bps(&self) -> u64 {
        self.tx_bps.load(Ordering::Relaxed)
    }

    /// Returns latest sampled download rate in bytes per second
    pub fn rx_bps(&self) -> u64 {
        self.rx_bps.load(Ordering::Relaxed)
    }

    /// Returns elapsed seconds since the last handshake, or `None` if no handshake has completed
    pub fn last_handshake_secs(&self) -> Option<u64> {
        let val = self.last_handshake_secs.load(Ordering::Relaxed);
        if val >= 0 { Some(val as u64) } else { None }
    }
}

impl TunRegistration {
    fn register(active_tuns: Arc<RwLock<BTreeSet<String>>>, name: String) -> Self {
        if let Ok(mut guard) = active_tuns.write() {
            guard.insert(name.clone());
        }
        Self { name, active_tuns }
    }
}

impl Drop for TunRegistration {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active_tuns.write() {
            guard.remove(&self.name);
        }
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}
