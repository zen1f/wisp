use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use wisp_helper_ctl::{SessionSpec, WireGuardSpec, WstunnelSpec};

/// User interface language preference
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Language {
    /// Follow macOS system preferred languages
    #[default]
    Auto,
    /// Simplified Chinese
    ZhCn,
    /// English
    En,
}

/// Persisted WireGuard profile settings retaining TOML defaults for backward compatibility
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardConfig {
    /// Profile display name
    #[serde(default = "default_profile_name")]
    pub name: String,
    /// Base64-encoded client private key
    pub private_key: String,
    /// Base64-encoded peer public key
    pub peer_public_key: String,
    /// Optional Base64-encoded pre-shared key
    #[serde(default)]
    pub preshared_key: Option<String>,
    /// Remote WireGuard UDP endpoint (`host:port`) for direct mode
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Local utun IPv4 address
    pub address: String,
    /// Local utun IPv4 subnet mask
    #[serde(default = "default_netmask")]
    pub netmask: String,
    /// Interface MTU in bytes
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Optional persistent keepalive interval in seconds
    #[serde(default = "default_keepalive")]
    pub persistent_keepalive: Option<u16>,
    /// IPv4 CIDR routes routed through the tunnel
    pub allowed_ips: Vec<String>,
    /// Optional DNS server addresses
    #[serde(default)]
    pub dns: Vec<String>,
}

fn default_profile_name() -> String {
    "default".to_string()
}

fn default_netmask() -> String {
    "255.255.255.0".to_string()
}

fn default_mtu() -> u16 {
    1280
}

fn default_keepalive() -> Option<u16> {
    Some(25)
}

impl Default for WireGuardConfig {
    fn default() -> Self {
        Self {
            name: default_profile_name(),
            private_key: String::new(),
            peer_public_key: String::new(),
            preshared_key: None,
            endpoint: Some("your.ddns.com:51820".to_string()),
            address: "10.0.0.2".to_string(),
            netmask: default_netmask(),
            mtu: default_mtu(),
            persistent_keepalive: default_keepalive(),
            allowed_ips: vec!["10.0.0.0/24".to_string()],
            dns: Vec::new(),
        }
    }
}

/// Persisted WebSocket tunnel settings stored independently from runtime launch specs
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WstunnelConfig {
    /// Whether WebSocket tunneling is enabled
    #[serde(default)]
    pub enabled: bool,
    /// Remote wstunnel server URL (`wss://` or `ws://`)
    #[serde(default = "default_server_url")]
    pub server_url: String,
    /// HTTP Upgrade path prefix
    #[serde(default = "default_path_prefix")]
    pub path_prefix: String,
    /// Remote WireGuard forward target (`host:port` or bare port)
    #[serde(default = "default_remote_wg_addr")]
    pub remote_wg_addr: String,
    /// WebSocket ping keepalive interval in seconds
    #[serde(default = "default_ping_freq")]
    pub ping_frequency_sec: u64,
    /// Whether to strictly verify the remote server TLS certificate
    #[serde(default)]
    pub tls_verify_certificate: bool,
}

fn default_remote_wg_addr() -> String {
    "127.0.0.1:51820".to_string()
}

fn default_server_url() -> String {
    "wss://your.ddns.com:8443".to_string()
}

fn default_path_prefix() -> String {
    "v1".to_string()
}

fn default_ping_freq() -> u64 {
    20
}

impl Default for WstunnelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_url: default_server_url(),
            path_prefix: default_path_prefix(),
            remote_wg_addr: default_remote_wg_addr(),
            ping_frequency_sec: default_ping_freq(),
            tls_verify_certificate: false,
        }
    }
}

/// Persisted desktop application configuration owning `config.toml` and `.conf` backward compatibility
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    /// User interface language preference
    #[serde(default)]
    pub language: Language,
    /// Whether live transfer speeds are shown next to the menu bar icon
    #[serde(default = "default_show_speed_in_bar")]
    pub show_speed_in_bar: bool,
    /// WireGuard profile settings
    pub wireguard: WireGuardConfig,
    /// WebSocket tunnel settings
    #[serde(default)]
    pub wstunnel: WstunnelConfig,
}

fn default_show_speed_in_bar() -> bool {
    true
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            language: Language::default(),
            show_speed_in_bar: true,
            wireguard: WireGuardConfig::default(),
            wstunnel: WstunnelConfig::default(),
        }
    }
}

impl AppConfig {
    /// Loads a TOML configuration file or imports a standard WireGuard `.conf` file
    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).with_context(|| format!("failed to read config file: {}", path.display()))?;
        if path.extension().and_then(|s| s.to_str()) == Some("conf") {
            let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or("imported");
            return Self::from_wg_conf(&content, name, None);
        }
        let cfg: Self = toml::from_str(&content).context("failed to parse TOML config")?;
        Ok(cfg)
    }

    /// Serializes this configuration as pretty-printed TOML and writes it to `path`
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).context("failed to create config directory")?;
        }
        let content = toml::to_string_pretty(self).context("failed to serialize TOML config")?;
        fs::write(path, content).with_context(|| format!("failed to write config file: {}", path.display()))?;
        Ok(())
    }

    /// Returns whether both WireGuard keys are populated with non-placeholder values
    pub fn has_valid_keys(&self) -> bool {
        !self.wireguard.private_key.trim().is_empty()
            && !self.wireguard.private_key.contains("REPLACE_WITH_")
            && !self.wireguard.peer_public_key.trim().is_empty()
            && !self.wireguard.peer_public_key.contains("REPLACE_WITH_")
    }

    /// Parses standard WireGuard `.conf` text (plus optional `# wstunnel_*` comments) into an [`AppConfig`]
    pub fn from_wg_conf(conf_text: &str, profile_name: &str, existing_ws: Option<WstunnelConfig>) -> Result<Self> {
        let mut section = "";
        let mut private_key = String::new();
        let mut peer_public_key = String::new();
        let mut preshared_key: Option<String> = None;
        let mut endpoint: Option<String> = None;
        let mut address = String::from("10.0.0.2");
        let mut netmask = String::from("255.255.255.0");
        let mut mtu: u16 = 1280;
        let mut persistent_keepalive: Option<u16> = Some(25);
        let mut allowed_ips: Vec<String> = Vec::new();
        let mut dns: Vec<String> = Vec::new();
        let mut ws = existing_ws.unwrap_or_default();

        for raw_line in conf_text.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if let Some(comment) = trimmed.strip_prefix('#').or_else(|| trimmed.strip_prefix(';')) {
                if let Some((k, v)) = comment.split_once('=') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().trim_matches('"');
                    match key.as_str() {
                        "wstunnel_url" | "wisp.wstunnel_url" => ws.server_url = val.to_string(),
                        "wstunnel_prefix" | "wisp.path_prefix" => ws.path_prefix = val.to_string(),
                        "wstunnel_enabled" | "wisp.wstunnel_enabled" => {
                            ws.enabled = matches!(val, "true" | "1" | "yes" | "on");
                        }
                        "wstunnel_remote_addr" | "wisp.remote_wg_addr" => {
                            ws.remote_wg_addr = val.to_string();
                        }
                        "wstunnel_remote_port" | "wisp.remote_wg_port" => {
                            if let Ok(p) = val.parse::<u16>() {
                                ws.remote_wg_addr = format!("127.0.0.1:{p}");
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }

            let line = trimmed.split('#').next().unwrap_or(trimmed).trim();
            if line.starts_with('[') && line.ends_with(']') {
                section = &line[1..line.len() - 1];
                continue;
            }

            let Some((raw_k, raw_v)) = line.split_once('=') else {
                continue;
            };
            let k = raw_k.trim().to_ascii_lowercase();
            let v = raw_v.trim();

            if section.eq_ignore_ascii_case("Interface") {
                match k.as_str() {
                    "privatekey" => private_key = v.to_string(),
                    "address" => {
                        for part in v.split(',') {
                            let part = part.trim();
                            if let Some((ip_str, prefix_str)) = part.split_once('/') {
                                if ip_str.parse::<Ipv4Addr>().is_ok() {
                                    address = ip_str.to_string();
                                    if let Ok(prefix) = prefix_str.parse::<u8>() {
                                        netmask = Self::prefix_to_netmask(prefix).to_string();
                                    }
                                    break;
                                }
                            } else if part.parse::<Ipv4Addr>().is_ok() {
                                address = part.to_string();
                                break;
                            }
                        }
                    }
                    "mtu" => {
                        if let Ok(m) = v.parse::<u16>() {
                            mtu = m;
                        }
                    }
                    "dns" => {
                        dns = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                    }
                    _ => {}
                }
            } else if section.eq_ignore_ascii_case("Peer") {
                match k.as_str() {
                    "publickey" => peer_public_key = v.to_string(),
                    "presharedkey" => {
                        if !v.is_empty() {
                            preshared_key = Some(v.to_string());
                        }
                    }
                    "endpoint" => {
                        if !v.is_empty() {
                            endpoint = Some(v.to_string());
                            if let Some((_, port_str)) = v.rsplit_once(':')
                                && let Ok(p) = port_str.parse::<u16>()
                                && ws.remote_wg_addr.starts_with("127.0.0.1:")
                            {
                                ws.remote_wg_addr = format!("127.0.0.1:{p}");
                            }
                        }
                    }
                    "allowedips" => {
                        for cidr in v.split(',') {
                            let cidr = cidr.trim();
                            if !cidr.is_empty() && !cidr.contains(':') {
                                allowed_ips.push(cidr.to_string());
                            }
                        }
                    }
                    "persistentkeepalive" => {
                        if let Ok(ka) = v.parse::<u16>() {
                            persistent_keepalive = if ka > 0 { Some(ka) } else { None };
                        }
                    }
                    _ => {}
                }
            }
        }

        if private_key.is_empty() {
            return Err(anyhow!("missing [Interface] PrivateKey in wireguard config"));
        }
        if peer_public_key.is_empty() {
            return Err(anyhow!("missing [Peer] PublicKey in wireguard config"));
        }
        if allowed_ips.is_empty() {
            allowed_ips.push("0.0.0.0/0".to_string());
        }

        Ok(Self {
            language: Language::default(),
            show_speed_in_bar: true,
            wireguard: WireGuardConfig {
                name: profile_name.to_string(),
                private_key,
                peer_public_key,
                preshared_key,
                endpoint,
                address,
                netmask,
                mtu,
                persistent_keepalive,
                allowed_ips,
                dns,
            },
            wstunnel: ws,
        })
    }

    fn prefix_to_netmask(prefix: u8) -> Ipv4Addr {
        let p = prefix.min(32);
        let mask: u32 = if p == 0 { 0 } else { !0u32 << (32 - p) };
        Ipv4Addr::from(mask)
    }
}

impl TryFrom<&AppConfig> for SessionSpec {
    type Error = anyhow::Error;

    fn try_from(cfg: &AppConfig) -> Result<Self> {
        let spec = Self {
            wireguard: WireGuardSpec {
                profile_name: cfg.wireguard.name.clone(),
                private_key: cfg.wireguard.private_key.clone(),
                peer_public_key: cfg.wireguard.peer_public_key.clone(),
                preshared_key: cfg.wireguard.preshared_key.clone(),
                endpoint: cfg.wireguard.endpoint.clone(),
                address: cfg.wireguard.address.clone(),
                netmask: cfg.wireguard.netmask.clone(),
                mtu: cfg.wireguard.mtu,
                persistent_keepalive: cfg.wireguard.persistent_keepalive,
                allowed_ips: cfg.wireguard.allowed_ips.clone(),
                dns: cfg.wireguard.dns.clone(),
            },
            wstunnel: cfg.wstunnel.enabled.then(|| WstunnelSpec {
                server_url: cfg.wstunnel.server_url.clone(),
                path_prefix: cfg.wstunnel.path_prefix.clone(),
                remote_wg_addr: cfg.wstunnel.remote_wg_addr.clone(),
                ping_frequency_sec: cfg.wstunnel.ping_frequency_sec,
                tls_verify_certificate: cfg.wstunnel.tls_verify_certificate,
            }),
        };
        spec.validate()?;
        Ok(spec)
    }
}

/// Persistent profile repository managing `config.toml` and named profiles indexed in a `BTreeMap`
pub struct ProfileStore {
    active_path: PathBuf,
    profiles_dir: PathBuf,
    by_name: BTreeMap<String, AppConfig>,
}

impl ProfileStore {
    /// Opens or initializes the user configuration directory (`~/Library/Application Support/Wisp`)
    pub fn open() -> Result<Self> {
        let base_dir = if let Ok(home) = env::var("HOME") {
            PathBuf::from(home).join("Library/Application Support/Wisp")
        } else {
            PathBuf::from("/tmp/wisp-config")
        };
        let active_path = base_dir.join("config.toml");
        let profiles_dir = base_dir.join("profiles");
        fs::create_dir_all(&profiles_dir).context("failed to create profiles directory")?;

        if !active_path.exists() {
            AppConfig::default().save(&active_path)?;
        }

        let mut store = Self {
            active_path,
            profiles_dir,
            by_name: BTreeMap::new(),
        };
        store.reload()?;
        Ok(store)
    }

    /// Rescans saved profile files on disk and rebuilds the internal `BTreeMap` index
    pub fn reload(&mut self) -> Result<()> {
        self.by_name.clear();
        if let Ok(entries) = fs::read_dir(&self.profiles_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("toml")
                    && let Ok(mut cfg) = AppConfig::load(&path)
                {
                    if cfg.wireguard.name.is_empty()
                        && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                    {
                        cfg.wireguard.name = stem.to_string();
                    }
                    self.by_name.insert(cfg.wireguard.name.clone(), cfg);
                }
            }
        }
        let active = self.load_active();
        if active.has_valid_keys() && !self.by_name.contains_key(&active.wireguard.name) {
            let target = self.profiles_dir.join(format!("{}.toml", active.wireguard.name));
            let _ = active.save(&target);
            self.by_name.insert(active.wireguard.name.clone(), active);
        }
        Ok(())
    }

    /// Returns the path of the active `config.toml` file
    pub fn active_path(&self) -> &Path {
        &self.active_path
    }

    /// Loads the active configuration, falling back to defaults if parsing fails
    pub fn load_active(&self) -> AppConfig {
        AppConfig::load(&self.active_path).unwrap_or_default()
    }

    /// Persists the active configuration and mirrors valid profiles into the named profile store
    pub fn save_active(&mut self, cfg: &AppConfig) -> Result<()> {
        cfg.save(&self.active_path)?;
        if cfg.has_valid_keys() {
            let profile_file = self.profiles_dir.join(format!("{}.toml", cfg.wireguard.name));
            cfg.save(&profile_file)?;
            self.by_name.insert(cfg.wireguard.name.clone(), cfg.clone());
        }
        Ok(())
    }

    /// Imports a `.conf` or `.toml` profile from `picked_path` into the profile repository
    pub fn import_file(&mut self, picked_path: &Path, existing_ws: Option<WstunnelConfig>) -> Result<AppConfig> {
        let content = fs::read_to_string(picked_path).with_context(|| format!("failed to read file: {}", picked_path.display()))?;
        let raw_stem = picked_path.file_stem().and_then(|s| s.to_str()).unwrap_or("imported");
        let stem = raw_stem.strip_suffix(".conf").unwrap_or(raw_stem);

        let cfg = if picked_path.extension().and_then(|s| s.to_str()) == Some("toml") {
            let mut parsed: AppConfig = toml::from_str(&content).context("failed to parse TOML profile")?;
            if parsed.wireguard.name.is_empty() || parsed.wireguard.name == "default" {
                parsed.wireguard.name = stem.to_string();
            }
            parsed
        } else {
            AppConfig::from_wg_conf(&content, stem, existing_ws)?
        };

        let target = self.profiles_dir.join(format!("{}.toml", cfg.wireguard.name));
        cfg.save(&target)?;
        self.by_name.insert(cfg.wireguard.name.clone(), cfg.clone());
        Ok(cfg)
    }

    /// Looks up a saved profile by name
    pub fn find(&self, name: &str) -> Option<&AppConfig> {
        self.by_name.get(name)
    }

    /// Returns all saved profiles sorted by profile name
    pub fn all(&self) -> &BTreeMap<String, AppConfig> {
        &self.by_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_wg_conf_standard_and_extensions() {
        let sample = r#"
# wstunnel_url = wss://tunnel.example.com:8443
# wstunnel_prefix = SecretPath99
# wstunnel_enabled = true

[Interface]
PrivateKey = Y2xpZW50X3ByaXZhdGVfa2V5XzMyX2J5dGVzX2Jhc2U2NA==
Address = 10.8.0.2/24, fd00::2/64
MTU = 1380
DNS = 1.1.1.1, 8.8.8.8

[Peer]
PublicKey = c2VydmVyX3B1YmxpY19rZXlfMzJfYnl0ZXNfYmFzZTY0
Endpoint = vpn.example.com:51820
AllowedIPs = 10.8.0.0/24, 192.168.50.0/24
PersistentKeepalive = 20
"#;
        let cfg = AppConfig::from_wg_conf(sample, "office", None).unwrap();
        assert_eq!(cfg.wireguard.name, "office");
        assert_eq!(cfg.wireguard.address, "10.8.0.2");
        assert_eq!(cfg.wireguard.netmask, "255.255.255.0");
        assert_eq!(cfg.wireguard.mtu, 1380);
        assert_eq!(cfg.wireguard.endpoint.as_deref(), Some("vpn.example.com:51820"));
        assert_eq!(cfg.wireguard.allowed_ips, vec!["10.8.0.0/24", "192.168.50.0/24"]);
        assert_eq!(cfg.wireguard.persistent_keepalive, Some(20));
        assert!(cfg.wstunnel.enabled);
        assert_eq!(cfg.wstunnel.server_url, "wss://tunnel.example.com:8443");
        assert_eq!(cfg.wstunnel.path_prefix, "SecretPath99");
        assert_eq!(cfg.wstunnel.remote_wg_addr, "127.0.0.1:51820");
    }

    #[test]
    fn test_app_config_to_session_spec_conversion() {
        let sample = r#"
[Interface]
PrivateKey = Y2xpZW50X3ByaXZhdGVfa2V5XzMyX2J5dGVzX2Jhc2U2NA==
Address = 10.0.0.2/24

[Peer]
PublicKey = c2VydmVyX3B1YmxpY19rZXlfMzJfYnl0ZXNfYmFzZTY0
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
"#;
        let mut cfg = AppConfig::from_wg_conf(sample, "home", None).unwrap();
        let direct_spec = SessionSpec::try_from(&cfg).unwrap();
        assert!(direct_spec.wstunnel.is_none());
        assert_eq!(direct_spec.wireguard.profile_name, "home");

        cfg.wstunnel.enabled = true;
        cfg.wstunnel.server_url = "wss://tunnel.example.com:443".to_string();
        let ws_spec = SessionSpec::try_from(&cfg).unwrap();
        let ws = ws_spec.wstunnel.expect("expected wstunnel spec when enabled");
        assert_eq!(ws.server_url, "wss://tunnel.example.com:443");
    }
}
