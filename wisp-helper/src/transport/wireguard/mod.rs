mod route;
mod tun;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use wisp_helper_ctl::WireGuardSpec;

pub(crate) use self::route::RoutePlan;
use self::route::{HostAddrWatcher, TunnelRoutes};
use self::tun::{TunConfig, TunDevice};

const MAX_PKT: usize = 65535;

/// Clean termination reason returned by [`Engine::run`]
pub enum EngineExit {
    /// Stopped normally due to cancellation
    Cancelled,
    /// Auto-stopped because a host network address change overlapped tunnel `allowed_ips`
    NetworkConflict(String),
}

/// Lock-free atomic WireGuard transport counters updated by [`Engine`] and read by state reporting
pub struct Metrics {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_bps: AtomicU64,
    rx_bps: AtomicU64,
    last_handshake_secs: AtomicI64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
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

/// WireGuard data-plane engine bridging the OS TUN interface with an encrypted UDP socket
pub struct Engine {
    spec: WireGuardSpec,
    target_endpoint: SocketAddr,
    outer_server_ip: Option<IpAddr>,
    metrics: Arc<Metrics>,
}

impl Engine {
    /// Creates a WireGuard engine targeting `target_endpoint`
    pub fn new(spec: WireGuardSpec, target_endpoint: SocketAddr, outer_server_ip: Option<IpAddr>, metrics: Arc<Metrics>) -> Self {
        Self {
            spec,
            target_endpoint,
            outer_server_ip,
            metrics,
        }
    }

    /// Runs the TUN and UDP packet loop along with protocol, speed, and host-network change watchers until cancelled or a fatal I/O error occurs
    pub async fn run(&self, cancel: CancellationToken) -> Result<EngineExit> {
        let mut tunn = self.build_tunn()?;
        let tun_cfg = TunConfig::try_from(&self.spec)?;
        let route_plan = RoutePlan::from_allowed_ips(&self.spec.allowed_ips, self.outer_server_ip)?;

        let tun_dev = TunDevice::open(&tun_cfg)?;
        let _routes = TunnelRoutes::install(tun_dev.interface(), &route_plan)?;
        let mut addr_watcher = match HostAddrWatcher::open() {
            Ok(watcher) => Some(watcher),
            Err(err) => {
                log::warn!("host address change watcher unavailable, continuing without auto-disconnect: {err:#}");
                None
            }
        };
        let mut last_host_addrs = RoutePlan::snapshot_host_ipv4_addrs(Some(tun_cfg.address)).unwrap_or_default();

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
        let mut last_tx = 0u64;
        let mut last_rx = 0u64;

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
                res = wait_host_addr_change(addr_watcher.as_ref()) => {
                    match res {
                        Ok(()) => {
                            if let Ok(current) = RoutePlan::snapshot_host_ipv4_addrs(Some(tun_cfg.address))
                                && current != last_host_addrs
                            {
                                last_host_addrs = current;
                                if let Err(conflict) = RoutePlan::check_allowed_ips_against_addrs(&self.spec.allowed_ips, &last_host_addrs) {
                                    let reason = format!("{conflict:#}");
                                    log::warn!("host network changed into tunnel subnet, auto-stopping: {reason}");
                                    return Ok(EngineExit::NetworkConflict(reason));
                                }
                            }
                        }
                        Err(err) => {
                            log::warn!("host address watcher failed, disabling auto-disconnect: {err:#}");
                            addr_watcher = None;
                        }
                    }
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
                    self.metrics
                        .record_handshake(tunn.time_since_last_handshake().map(|d| d.as_secs()));
                }
                _ = timer.tick() => {
                    match tunn.update_timers(&mut enc_buf) {
                        TunnResult::WriteToNetwork(pkt) => {
                            if udp.send(pkt).await.is_ok() {
                                self.metrics.record_tx(pkt.len() as u64);
                            }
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

async fn wait_host_addr_change(watcher: Option<&HostAddrWatcher>) -> Result<()> {
    match watcher {
        Some(watcher) => watcher.wait_change().await,
        None => std::future::pending().await,
    }
}
