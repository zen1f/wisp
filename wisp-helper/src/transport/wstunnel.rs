use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio_util::sync::CancellationToken;
use url::Url;
use wisp_helper_ctl::WstunnelSpec;
use wstunnel as ext_wstunnel;
use wstunnel::config as ext_config;
use wstunnel::executor as ext_executor;
use wstunnel::tunnel::ca_reloader as ext_ca;

/// Embedded WebSocket tunnel client forwarding local loopback UDP traffic to the remote `wstunnel` server
pub struct Client {
    spec: WstunnelSpec,
    local_udp_port: u16,
}

impl Client {
    /// Creates a WebSocket tunnel client listening on `127.0.0.1:{local_udp_port}`
    pub fn new(spec: WstunnelSpec, local_udp_port: u16) -> Self {
        Self { spec, local_udp_port }
    }

    /// Runs the embedded `wstunnel` client until `cancel` is triggered or a fatal transport error occurs
    pub async fn run(&self, cancel: CancellationToken) -> Result<()> {
        let (remote_host, remote_port) = self.spec.parse_remote_target()?;
        let remote_url = Url::parse(self.spec.server_url.trim()).with_context(|| format!("failed to parse wstunnel server_url: {}", self.spec.server_url))?;

        log::info!(
            "starting embedded wstunnel client, local_port={}, remote_target={remote_host}:{remote_port}, server={}",
            self.local_udp_port,
            self.spec.server_url
        );

        ext_ca::SystemCaReloader::start(None);

        let local_bind = SocketAddr::from(([127, 0, 0, 1], self.local_udp_port));
        let tunnel_mapping = ext_config::LocalToRemote {
            local_protocol: ext_wstunnel::LocalProtocol::Udp { timeout: None },
            local: local_bind,
            remote: (remote_host, remote_port),
        };

        let req = ext_config::ClientCreationRequest {
            local_to_remote: vec![tunnel_mapping],
            remote_to_local: Vec::new(),
            socket_so_mark: None,
            connection_min_idle: 0,
            connection_retry_max_backoff: Duration::from_secs(30),
            reverse_tunnel_connection_retry_max_backoff: Duration::from_secs(1),
            tls_sni_override: None,
            tls_sni_disable: false,
            tls_ech_enable: false,
            tls_verify_certificate: self.spec.tls_verify_certificate,
            http_proxy: None,
            http_proxy_login: None,
            http_proxy_password: None,
            http_upgrade_path_prefix: self.spec.path_prefix.clone(),
            http_upgrade_credentials: None,
            websocket_ping_frequency: Some(Duration::from_secs(self.spec.ping_frequency_sec)),
            websocket_mask_frame: false,
            http_headers: Vec::new(),
            http_headers_file: None,
            remote_addr: remote_url,
            tls_certificate: None,
            tls_private_key: None,
            dns_resolver: Vec::new(),
            dns_resolver_prefer_ipv4: true,
        };

        let executor = ext_executor::JoinSetTokioExecutor::default();
        let result = tokio::select! {
            _ = cancel.cancelled() => {
                log::info!("wstunnel client cancelled, closing websocket tunnel");
                Ok(())
            }
            r = ext_wstunnel::run_client(req, executor.clone()) => {
                r.map_err(|e| anyhow!("wstunnel client exited with error: {e:#}"))
            }
        };
        executor.abort_all();
        result
    }
}
