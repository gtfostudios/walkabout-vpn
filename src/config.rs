// TOML v1.1 configuration loader, defaults, wg binary discovery, and atomic 0600 persistence.

use crate::validate::{validate_cidr_list, validate_interface_name, validate_sha256_hex};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_interface")]
    pub interface: String,
    #[serde(default = "default_wg_config_path")]
    pub config_path: PathBuf,
    #[serde(default = "default_adopt_existing")]
    pub adopt_existing: bool,
    #[serde(default = "default_unix_socket")]
    pub unix_socket: String,
    #[serde(default = "default_named_pipe")]
    pub named_pipe: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_bin: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,
    #[serde(default)]
    pub remote: RemoteConfig,
    #[serde(default)]
    pub lan_pbr: LanPbrConfig,
}

/// Optional LAN-ingress policy-based routing (off by default).
/// When enabled, LAN clients using this host (or its VRRP VIP) as their gateway inherit global
/// split-routing rules (`wguXXX`), with hairpin masquerading for non-VPN traffic and optional
/// transparent DNS redirection for devices that hardcode external DNS (e.g. `8.8.8.8`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LanPbrConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub redirect_dns_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_remote_listen")]
    pub listen: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_sha256: Option<String>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
}

impl Default for RemoteConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_remote_listen(),
            tls_cert: None,
            tls_key: None,
            token_sha256: None,
            allowed_cidrs: Vec::new(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            interface: default_interface(),
            config_path: default_wg_config_path(),
            adopt_existing: default_adopt_existing(),
            unix_socket: default_unix_socket(),
            named_pipe: default_named_pipe(),
            wg_bin: None,
            state_dir: None,
            remote: RemoteConfig::default(),
            lan_pbr: LanPbrConfig::default(),
        }
    }
}

pub fn default_interface() -> String {
    "wg0".to_string()
}

pub fn default_adopt_existing() -> bool {
    true
}

pub fn default_remote_listen() -> String {
    "0.0.0.0:8443".to_string()
}

pub fn default_daemon_config_path() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        PathBuf::from(base).join("walkabout-vpn").join("config.toml")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/walkabout-vpn/config.toml")
    }
}

pub fn default_wg_config_path_for(interface: &str) -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        PathBuf::from(base)
            .join("WireGuard")
            .join("Configurations")
            .join(format!("{}.conf", interface))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(format!("/etc/wireguard/{}.conf", interface))
    }
}

pub fn default_wg_config_path() -> PathBuf {
    default_wg_config_path_for("wg0")
}

pub fn default_unix_socket() -> String {
    "/run/walkabout-vpn/control.sock".to_string()
}

pub fn default_named_pipe() -> String {
    r"\\.\pipe\walkabout-vpn".to_string()
}

pub fn default_system_state_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        PathBuf::from(base).join("walkabout-vpn")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/var/lib/walkabout-vpn")
    }
}

impl Config {
    /// Load and validate a TOML v1.1 daemon config from disk.
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config '{}': {}", path.display(), e))?;
        let cfg: Config = toml::from_str(&content)
            .map_err(|e| format!("failed to parse TOML config '{}': {}", path.display(), e))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate all config invariants (interface name, remote CIDRs, token hash format).
    pub fn validate(&self) -> Result<(), String> {
        validate_interface_name(&self.interface).map_err(|e| e.to_string())?;
        validate_cidr_list(&self.remote.allowed_cidrs).map_err(|e| e.to_string())?;
        if let Some(hash) = &self.remote.token_sha256
            && !hash.is_empty()
        {
            validate_sha256_hex("remote.token_sha256", hash).map_err(|e| e.to_string())?;
        }
        if self.lan_pbr.enabled {
            if self.lan_pbr.interface.trim().is_empty() {
                return Err("lan_pbr.interface must be set when lan_pbr.enabled = true".to_string());
            }
            validate_interface_name(&self.lan_pbr.interface).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Resolve effective state directory for `paused-peers.json`.
    /// Uses system `/var/lib/walkabout-vpn` for the default config path, or the config's parent
    /// directory when invoked with a custom `--config` path (e.g. non-root testing).
    pub fn effective_state_dir(&self, daemon_config_path: &Path) -> PathBuf {
        if let Some(dir) = &self.state_dir {
            return dir.clone();
        }
        if daemon_config_path == default_daemon_config_path() {
            default_system_state_dir()
        } else {
            daemon_config_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(default_system_state_dir)
        }
    }

    /// Resolve path to `paused-peers.json`.
    pub fn paused_peers_path(&self, daemon_config_path: &Path) -> PathBuf {
        self.effective_state_dir(daemon_config_path)
            .join("paused-peers.json")
    }

    /// Resolve the `wg` binary path using explicit override or platform search order.
    pub fn resolve_wg_bin(&self) -> Option<PathBuf> {
        if let Some(explicit) = &self.wg_bin {
            if is_executable_file(explicit) {
                return Some(explicit.clone());
            }
            return None;
        }
        detect_wg_binary()
    }

    /// Serialize to TOML and write atomically with 0600 permissions.
    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let rendered = toml::to_string_pretty(self)
            .map_err(|e| format!("failed to serialize config: {}", e))?;
        write_file_atomic_0600(path, rendered.as_bytes())
    }
}

/// Auto-detect `wg` binary in PATH and standard OS install locations.
pub fn detect_wg_binary() -> Option<PathBuf> {
    #[cfg(windows)]
    let bin_name = "wg.exe";
    #[cfg(not(windows))]
    let bin_name = "wg";

    // 1. Search PATH entries first.
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join(bin_name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    // 2. Check standard OS fallback paths.
    #[cfg(windows)]
    let fallbacks: Vec<PathBuf> = {
        let mut list = vec![PathBuf::from(r"C:\Program Files\WireGuard\wg.exe")];
        if let Ok(pf) = std::env::var("ProgramFiles") {
            let p = PathBuf::from(pf).join("WireGuard").join("wg.exe");
            if !list.contains(&p) {
                list.push(p);
            }
        }
        list
    };

    #[cfg(not(windows))]
    let fallbacks: Vec<PathBuf> = vec![
        PathBuf::from("/usr/bin/wg"),
        PathBuf::from("/usr/sbin/wg"),
        PathBuf::from("/usr/local/bin/wg"),
    ];

    fallbacks.into_iter().find(|p| is_executable_file(p))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Atomically write a secret or config file with mode 0600 on Unix (temp + chmod 0600 + rename).
pub fn write_file_atomic_0600(path: &Path, data: &[u8]) -> Result<(), String> {
    write_file_atomic_mode(path, data, 0o600)
}

/// Atomically write a file with the specified Unix mode (temp + chmod + sync + rename).
pub fn write_file_atomic_mode(path: &Path, data: &[u8], unix_mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create directory '{}': {}", parent.display(), e))?;

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|e| format!("csprng failure: {}", e))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        file_name,
        std::process::id(),
        hex::encode(rand_bytes)
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<(), String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(unix_mode);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed to create temp file '{}': {}", tmp_path.display(), e))?;

        file.write_all(data)
            .map_err(|e| format!("failed to write temp file '{}': {}", tmp_path.display(), e))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync temp file '{}': {}", tmp_path.display(), e))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Explicitly enforce mode even if umask was permissive.
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(unix_mode))
                .map_err(|e| format!("failed to chmod '{}': {}", tmp_path.display(), e))?;
        }
        #[cfg(not(unix))]
        let _ = unix_mode;

        fs::rename(&tmp_path, path).map_err(|e| {
            format!(
                "failed to atomically replace '{}' with '{}': {}",
                path.display(),
                tmp_path.display(),
                e
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_toml_v11_config() {
        let cfg = Config {
            interface: "wg1".into(),
            remote: RemoteConfig {
                enabled: true,
                listen: "127.0.0.1:8443".into(),
                allowed_cidrs: vec!["127.0.0.1/32".into(), "::1/128".into()],
                token_sha256: Some("a".repeat(64)),
                ..RemoteConfig::default()
            },
            ..Config::default()
        };

        let serialized = toml::to_string_pretty(&cfg).unwrap();
        let parsed: Config = toml::from_str(&serialized).unwrap();
        assert_eq!(parsed.interface, "wg1");
        assert!(parsed.adopt_existing);
        assert!(parsed.remote.enabled);
        assert_eq!(parsed.remote.allowed_cidrs.len(), 2);
        assert!(parsed.validate().is_ok());
    }

    #[test]
    fn invalid_config_rejected() {
        let cfg = Config {
            interface: "wg0;whoami".into(),
            ..Config::default()
        };
        assert!(cfg.validate().is_err());

        let cfg2 = Config {
            remote: RemoteConfig {
                token_sha256: Some("not-hex".into()),
                ..RemoteConfig::default()
            },
            ..Config::default()
        };
        assert!(cfg2.validate().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_enforces_0600_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("walkabout-vpn-cfg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");

        let cfg = Config::default();
        cfg.save_atomic(&path).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }
}
