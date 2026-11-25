use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use wisp_helper_ctl::{ServiceStatus, Snapshot, TrafficSpeed};

use crate::transport::wireguard;

/// Shared session state store aggregating subsystem statuses with atomic WireGuard transport metrics
pub struct StateStore {
    services: RwLock<HashMap<String, ServiceStatus>>,
    wg_metrics: Arc<wireguard::Metrics>,
    wstunnel_enabled: AtomicBool,
    profile_name: RwLock<String>,
    tunnel_ip: RwLock<String>,
    endpoint_display: RwLock<String>,
}

impl StateStore {
    /// Creates a state store bound to `wg_metrics`
    pub fn new(wg_metrics: Arc<wireguard::Metrics>) -> Self {
        Self {
            services: RwLock::new(HashMap::new()),
            wg_metrics,
            wstunnel_enabled: AtomicBool::new(false),
            profile_name: RwLock::new("default".to_string()),
            tunnel_ip: RwLock::new("10.0.0.2".to_string()),
            endpoint_display: RwLock::new(String::new()),
        }
    }

    /// Populates immutable session metadata for the active profile and transport mode
    pub fn init_meta(&self, wstunnel_enabled: bool, profile_name: &str, tunnel_ip: &str, endpoint_display: &str) {
        self.wstunnel_enabled.store(wstunnel_enabled, Ordering::Relaxed);
        *self.profile_name.write().unwrap() = profile_name.to_string();
        *self.tunnel_ip.write().unwrap() = tunnel_ip.to_string();
        *self.endpoint_display.write().unwrap() = endpoint_display.to_string();
    }

    /// Updates the operational status of a named subsystem
    pub fn set_status(&self, name: &str, status: ServiceStatus) {
        self.services.write().unwrap().insert(name.to_string(), status);
    }

    /// Reads the latest kernel-sampled upload and download rates
    pub fn speed(&self) -> TrafficSpeed {
        TrafficSpeed {
            tx_bps: self.wg_metrics.tx_bps(),
            rx_bps: self.wg_metrics.rx_bps(),
        }
    }

    /// Captures a consistent snapshot of the current tunnel session
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            services: self.services.read().unwrap().clone(),
            tx_bytes: self.wg_metrics.tx_bytes(),
            rx_bytes: self.wg_metrics.rx_bytes(),
            wstunnel_enabled: self.wstunnel_enabled.load(Ordering::Relaxed),
            profile_name: self.profile_name.read().unwrap().clone(),
            tunnel_ip: self.tunnel_ip.read().unwrap().clone(),
            endpoint_display: self.endpoint_display.read().unwrap().clone(),
            last_handshake_secs: self.wg_metrics.last_handshake_secs(),
        }
    }
}
