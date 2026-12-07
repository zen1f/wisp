use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::config::{AppSettings, ImportConflictPolicy, ImportOutcome, TunnelProfile, WireGuardConfig, WstunnelConfig, WstunnelDraft};

/// Legacy single-profile layout inside `config.toml` used solely for one-time migration into `profiles/`
#[derive(Deserialize)]
struct LegacyEmbeddedProfile {
    #[serde(default)]
    wstunnel: WstunnelConfig,
    wireguard: Option<WireGuardConfig>,
}

/// Persistent repository for application settings (`config.toml`) and tunnel profiles (`profiles/*.toml`)
pub struct ProfileStore {
    profiles_dir: PathBuf,
    settings_path: PathBuf,

    profiles: BTreeMap<String, TunnelProfile>,
}

impl ProfileStore {
    /// Opens or initializes the host platform standard Wisp configuration directory
    pub fn open() -> Result<Self> {
        Self::open_in(default_config_dir())
    }

    /// Opens or initializes the repository inside `base_dir`
    pub fn open_in(base_dir: PathBuf) -> Result<Self> {
        let profiles_dir = base_dir.join("profiles");
        let settings_path = base_dir.join("config.toml");
        fs::create_dir_all(&profiles_dir).context("failed to create profiles directory")?;

        if !settings_path.exists() {
            write_toml(&AppSettings::default(), &settings_path)?;
        }

        let mut store = Self {
            profiles_dir,
            settings_path,
            profiles: BTreeMap::new(),
        };
        store.reload()?;
        Ok(store)
    }

    /// Rescans `profiles/` on disk and migrates any legacy embedded profile in `config.toml`
    pub fn reload(&mut self) -> Result<()> {
        self.profiles.clear();

        if let Ok(entries) = fs::read_dir(&self.profiles_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                    continue;
                }
                let Ok(mut profile) = load_profile_file(&path) else {
                    continue;
                };
                if profile.wireguard.name.is_empty()
                    && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                {
                    profile.wireguard.name = stem.to_string();
                }
                self.profiles.insert(profile.wireguard.name.clone(), profile);
            }
        }

        self.migrate_legacy_profile();
        Ok(())
    }

    /// Returns the path of `config.toml`
    pub fn settings_path(&self) -> &Path {
        &self.settings_path
    }

    /// Returns the root configuration directory containing `config.toml` and `profiles/`
    pub fn config_dir(&self) -> PathBuf {
        self.settings_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.settings_path.clone())
    }

    /// Returns the on-disk TOML file path for `name` if the profile exists
    pub fn profile_path(&self, name: &str) -> Option<PathBuf> {
        if !self.profiles.contains_key(name) {
            return None;
        }
        Some(self.profiles_dir.join(format!("{name}.toml")))
    }

    /// Loads application-wide preferences from `config.toml`
    pub fn load_settings(&self) -> AppSettings {
        load_settings_file(&self.settings_path).unwrap_or_default()
    }

    /// Persists application-wide preferences to `config.toml`
    pub fn save_settings(&self, settings: &AppSettings) -> Result<()> {
        write_toml(settings, &self.settings_path)
    }

    /// Validates and persists the WebSocket tunnel draft for a single `profile_name`
    pub fn save_profile_wstunnel(&mut self, profile_name: &str, draft: &WstunnelDraft) -> Result<()> {
        let Some(existing) = self.profiles.get(profile_name) else {
            return Err(anyhow!("profile not found: {profile_name}"));
        };
        let mut candidate = existing.clone();
        candidate
            .apply_wstunnel_draft(draft.clone())
            .with_context(|| format!("invalid WebSocket settings for profile '{profile_name}'"))?;

        let target = self.profiles_dir.join(format!("{profile_name}.toml"));
        write_toml(&candidate, &target)?;
        self.profiles.insert(profile_name.to_owned(), candidate);
        Ok(())
    }

    /// Imports a `.conf` or `.toml` tunnel profile from `path` according to `policy`
    pub fn import_file(&mut self, path: &Path, existing_ws: Option<WstunnelConfig>, policy: ImportConflictPolicy) -> Result<ImportOutcome> {
        let content = fs::read_to_string(path).with_context(|| format!("failed to read file: {}", path.display()))?;
        let raw_stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("imported");
        let stem = raw_stem.strip_suffix(".conf").unwrap_or(raw_stem);

        let mut profile = if path.extension().and_then(|s| s.to_str()) == Some("toml") {
            let mut parsed: TunnelProfile = toml::from_str(&content).context("failed to parse TOML profile")?;
            if parsed.wireguard.name.is_empty() || parsed.wireguard.name == "default" {
                parsed.wireguard.name = stem.to_string();
            }
            parsed
        } else {
            TunnelProfile::from_wg_conf(&content, stem, existing_ws)?
        };

        if self.profiles.contains_key(profile.name()) {
            match policy {
                ImportConflictPolicy::Reject => {
                    let existing_name = profile.wireguard.name;
                    let suggested_name = self.next_available_name(&existing_name);
                    return Ok(ImportOutcome::Conflict {
                        existing_name,
                        suggested_name,
                    });
                }
                ImportConflictPolicy::Rename => {
                    profile.wireguard.name = self.next_available_name(profile.name());
                }
                ImportConflictPolicy::Overwrite => {}
            }
        }

        let target = self.profiles_dir.join(format!("{}.toml", profile.name()));
        write_toml(&profile, &target)?;
        self.profiles.insert(profile.wireguard.name.clone(), profile.clone());
        Ok(ImportOutcome::Imported(Box::new(profile)))
    }

    /// Deletes a saved tunnel profile from disk and memory
    pub fn delete_profile(&mut self, profile_name: &str) -> Result<()> {
        if self.profiles.remove(profile_name).is_none() {
            return Err(anyhow!("profile not found: {profile_name}"));
        }

        let target = self.profiles_dir.join(format!("{profile_name}.toml"));
        if target.exists() {
            fs::remove_file(&target).with_context(|| format!("failed to remove profile file: {}", target.display()))?;
        }
        Ok(())
    }

    /// Looks up a saved tunnel profile by name
    pub fn find(&self, profile_name: &str) -> Option<&TunnelProfile> {
        self.profiles.get(profile_name)
    }

    /// Returns all saved tunnel profiles sorted by profile name
    pub fn all(&self) -> &BTreeMap<String, TunnelProfile> {
        &self.profiles
    }

    fn next_available_name(&self, base: &str) -> String {
        let mut suffix = 2u32;
        loop {
            let candidate = format!("{base}-{suffix}");
            if !self.profiles.contains_key(&candidate) {
                return candidate;
            }
            suffix = suffix.saturating_add(1);
        }
    }

    fn migrate_legacy_profile(&mut self) {
        let Ok(content) = fs::read_to_string(&self.settings_path) else {
            return;
        };
        let Ok(legacy) = toml::from_str::<LegacyEmbeddedProfile>(&content) else {
            return;
        };
        let Some(wireguard) = legacy.wireguard else {
            return;
        };

        let profile = TunnelProfile {
            wireguard,
            wstunnel: legacy.wstunnel,
        };
        if !profile.has_valid_keys() || self.profiles.contains_key(profile.name()) {
            return;
        }

        let target = self.profiles_dir.join(format!("{}.toml", profile.name()));
        let _ = write_toml(&profile, &target);
        self.profiles.insert(profile.wireguard.name.clone(), profile);
    }
}

fn default_config_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        dirs::home_dir()
            .map(|home| home.join("Library").join("Application Support").join("Wisp"))
            .unwrap_or_else(|| env::temp_dir().join("wisp-config"))
    }

    #[cfg(target_os = "windows")]
    {
        dirs::config_dir()
            .map(|dir| dir.join("Wisp"))
            .unwrap_or_else(|| env::temp_dir().join("wisp-config"))
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        dirs::config_dir()
            .or_else(|| dirs::home_dir().map(|home| home.join(".config")))
            .map(|dir| dir.join("wisp"))
            .unwrap_or_else(|| env::temp_dir().join("wisp-config"))
    }
}

fn load_settings_file(path: &Path) -> Result<AppSettings> {
    let content = fs::read_to_string(path).with_context(|| format!("failed to read settings file: {}", path.display()))?;
    toml::from_str(&content).context("failed to parse TOML settings")
}

fn load_profile_file(path: &Path) -> Result<TunnelProfile> {
    let content = fs::read_to_string(path).with_context(|| format!("failed to read profile file: {}", path.display()))?;
    if path.extension().and_then(|s| s.to_str()) == Some("conf") {
        let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or("imported");
        return TunnelProfile::from_wg_conf(&content, name, None);
    }
    toml::from_str(&content).context("failed to parse TOML profile")
}

fn write_toml<T: Serialize>(value: &T, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).context("failed to create config directory")?;
    }
    let content = toml::to_string_pretty(value).context("failed to serialize TOML")?;
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("config.toml");
    let stage = path.with_file_name(format!(".{file_name}.{}.stage", std::process::id()));
    fs::write(&stage, content).with_context(|| format!("failed to stage file: {}", stage.display()))?;
    fs::rename(&stage, path).with_context(|| format!("failed to replace file: {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::config::Language;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        env::temp_dir().join(format!("wisp-store-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn test_profile_store_per_profile_wstunnel_and_delete() {
        let dir = unique_temp_dir("per-profile");
        let mut store = ProfileStore::open_in(dir.clone()).unwrap();

        let conf_home = dir.join("home.conf");
        let conf_office = dir.join("office.conf");
        fs::write(
            &conf_home,
            "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.9.0.1/24\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = home.example.com:51820\nAllowedIPs = 192.168.1.0/24\n",
        )
        .unwrap();
        fs::write(
            &conf_office,
            "[Interface]\nPrivateKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\nAddress = 10.20.0.2/24\n[Peer]\nPublicKey = DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=\nEndpoint = office.example.com:51820\nAllowedIPs = 10.20.0.0/16\n",
        )
        .unwrap();

        assert!(matches!(
            store.import_file(&conf_home, None, ImportConflictPolicy::Reject).unwrap(),
            ImportOutcome::Imported(_)
        ));
        assert!(matches!(
            store.import_file(&conf_office, None, ImportConflictPolicy::Reject).unwrap(),
            ImportOutcome::Imported(_)
        ));

        let conflict = store.import_file(&conf_home, None, ImportConflictPolicy::Reject).unwrap();
        assert_eq!(
            conflict,
            ImportOutcome::Conflict {
                existing_name: String::from("home"),
                suggested_name: String::from("home-2"),
            }
        );

        let renamed = store.import_file(&conf_home, None, ImportConflictPolicy::Rename).unwrap();
        match renamed {
            ImportOutcome::Imported(p) => assert_eq!(p.name(), "home-2"),
            ImportOutcome::Conflict { .. } => panic!("expected rename import to succeed"),
        }
        store.delete_profile("home-2").unwrap();

        store
            .save_profile_wstunnel(
                "home",
                &WstunnelDraft {
                    enabled: true,
                    server_url: String::from("wss://home.example.com:8443"),
                    path_prefix: String::from("v2"),
                    remote_wg_addr: String::from("51822"),
                    tls_verify_certificate: true,
                },
            )
            .unwrap();
        store
            .save_profile_wstunnel(
                "office",
                &WstunnelDraft {
                    enabled: false,
                    server_url: String::new(),
                    path_prefix: String::from("v1"),
                    remote_wg_addr: String::from("127.0.0.1:51820"),
                    tls_verify_certificate: false,
                },
            )
            .unwrap();

        let settings = AppSettings {
            language: Language::En,
            show_speed_in_bar: false,
        };
        store.save_settings(&settings).unwrap();

        let home = store.find("home").unwrap();
        assert!(home.wstunnel.enabled);
        assert_eq!(home.wstunnel.server_url, "wss://home.example.com:8443");
        assert_eq!(home.wstunnel.remote_wg_addr, "127.0.0.1:51822");

        let office = store.find("office").unwrap();
        assert!(!office.wstunnel.enabled);

        let loaded_settings = store.load_settings();
        assert_eq!(loaded_settings.language, Language::En);
        assert!(!loaded_settings.show_speed_in_bar);

        store.delete_profile("office").unwrap();
        assert!(store.find("office").is_none());
        assert!(!dir.join("profiles").join("office.toml").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
