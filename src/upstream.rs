// Provider-agnostic WireGuard upstream tunnel management.
// CRITICAL INVARIANTS:
// - NEVER touches `/etc/wireguard/wg0.conf` or the adopted primary interface (`config.interface`).
// - Upstream interfaces use isolated names (`^[a-zA-Z0-9_-]{1,15}$`, != primary) and routing tables (200..=250).
// - NEVER invokes `sh -c`; private keys & PSKs are passed strictly via 0600 `TempSecretFile`.
// - NEVER returns or logs `private_key` or `preshared_key` (`Debug` redacts both).

use crate::config::write_file_atomic_0600;
use crate::validate::{
    validate_address_cidr, validate_dns_servers, validate_endpoint, validate_keepalive,
    validate_mtu, validate_table_id, validate_upstream_interface, validate_upstream_slug,
    validate_wg_key,
};
use crate::wireguard::{TempSecretFile, parse_wg_dump, unix_now};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

pub const UPSTREAM_TABLE_MIN: u32 = 200;
pub const UPSTREAM_TABLE_MAX: u32 = 250;
pub const UPSTREAM_AUTO_TABLE_MIN: u32 = 201;
pub const UPSTREAM_FWMARK_BASE: u32 = 0x200;
pub const UPSTREAM_RULE_PREF_BASE: u32 = 1000;
pub const DEFAULT_UPSTREAM_MTU: u16 = 1420;

/// Compute deterministic fwmark for an isolated routing table (`0x200 + (table_id - 200)`).
pub fn fwmark_for_table(table_id: u32) -> u32 {
    UPSTREAM_FWMARK_BASE + table_id.saturating_sub(UPSTREAM_TABLE_MIN)
}

/// Compute default isolated interface name for a routing table (`wgu<table_id>`).
pub fn default_interface_for_table(table_id: u32) -> String {
    format!("wgu{}", table_id)
}

/// Compute `ip rule` preference (`1000 + table_id`).
pub fn rule_pref_for_table(table_id: u32) -> u32 {
    UPSTREAM_RULE_PREF_BASE + table_id
}

fn default_mtu() -> u16 {
    DEFAULT_UPSTREAM_MTU
}

fn default_true() -> bool {
    true
}

/// Stored configuration for a single upstream WireGuard tunnel (persisted 0600 in `upstreams.json`).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamConfig {
    pub slug: String,
    pub interface: String,
    pub table_id: u32,
    pub fwmark: u32,
    pub private_key: String,
    pub address_cidr: String,
    pub peer_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    pub endpoint: String,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u16>,
    #[serde(default = "default_true")]
    pub kill_switch: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl fmt::Debug for UpstreamConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never leak private_key or preshared_key into debug logs.
        f.debug_struct("UpstreamConfig")
            .field("slug", &self.slug)
            .field("interface", &self.interface)
            .field("table_id", &self.table_id)
            .field("fwmark", &format_args!("0x{:x}", self.fwmark))
            .field("private_key", &"[REDACTED]")
            .field("address_cidr", &self.address_cidr)
            .field("peer_public_key", &self.peer_public_key)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("endpoint", &self.endpoint)
            .field("dns_servers", &self.dns_servers)
            .field("mtu", &self.mtu)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("kill_switch", &self.kill_switch)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Live kernel telemetry for an upstream WireGuard interface.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamRuntimeStatus {
    pub running: bool,
    pub online: bool,
    pub latest_handshake: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Public API representation of an upstream tunnel (NEVER includes `private_key` or `preshared_key`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamPublicStatus {
    pub slug: String,
    pub interface: String,
    pub table_id: u32,
    pub fwmark: u32,
    pub enabled: bool,
    pub kill_switch: bool,
    pub endpoint: String,
    pub peer_public_key: String,
    pub address_cidr: String,
    pub dns_servers: Vec<String>,
    pub running: bool,
    pub online: bool,
    pub latest_handshake: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl UpstreamPublicStatus {
    pub fn from_config_and_runtime(cfg: &UpstreamConfig, rt: &UpstreamRuntimeStatus) -> Self {
        Self {
            slug: cfg.slug.clone(),
            interface: cfg.interface.clone(),
            table_id: cfg.table_id,
            fwmark: cfg.fwmark,
            enabled: cfg.enabled,
            kill_switch: cfg.kill_switch,
            endpoint: cfg.endpoint.clone(),
            peer_public_key: cfg.peer_public_key.clone(),
            address_cidr: cfg.address_cidr.clone(),
            dns_servers: cfg.dns_servers.clone(),
            running: rt.running,
            online: rt.online,
            latest_handshake: rt.latest_handshake,
            rx_bytes: rt.rx_bytes,
            tx_bytes: rt.tx_bytes,
        }
    }
}

/// Atomic 0600 JSON state store for upstream WireGuard tunnels (`<state_dir>/upstreams.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpstreamStore {
    #[serde(default)]
    pub upstreams: Vec<UpstreamConfig>,
}

impl UpstreamStore {
    pub fn load(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read upstream store '{}': {}", path.display(), e))?;
        if raw.trim().is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse upstream store '{}': {}", path.display(), e))
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("failed to serialize upstream store: {}", e))?;
        write_file_atomic_0600(path, &json)
    }

    pub fn get(&self, slug: &str) -> Option<&UpstreamConfig> {
        self.upstreams.iter().find(|u| u.slug == slug)
    }

    pub fn upsert(&mut self, upstream: UpstreamConfig) {
        if let Some(existing) = self.upstreams.iter_mut().find(|u| u.slug == upstream.slug) {
            *existing = upstream;
        } else {
            self.upstreams.push(upstream);
        }
        self.upstreams.sort_by(|a, b| a.slug.cmp(&b.slug));
    }

    pub fn remove(&mut self, slug: &str) -> Option<UpstreamConfig> {
        let idx = self.upstreams.iter().position(|u| u.slug == slug)?;
        Some(self.upstreams.remove(idx))
    }

    /// Allocate the lowest unused isolated table ID in `201..=250`.
    pub fn allocate_table_id(&self, excluding_slug: Option<&str>) -> Result<u32, String> {
        let used: HashSet<u32> = self
            .upstreams
            .iter()
            .filter(|u| excluding_slug != Some(u.slug.as_str()))
            .map(|u| u.table_id)
            .collect();
        for tid in UPSTREAM_AUTO_TABLE_MIN..=UPSTREAM_TABLE_MAX {
            if !used.contains(&tid) {
                return Ok(tid);
            }
        }
        Err("no free isolated routing table IDs available in 201..=250".into())
    }

    /// Check if another upstream already owns `table_id`.
    pub fn find_table_conflict(&self, table_id: u32, excluding_slug: Option<&str>) -> Option<&str> {
        self.upstreams
            .iter()
            .find(|u| u.table_id == table_id && excluding_slug != Some(u.slug.as_str()))
            .map(|u| u.slug.as_str())
    }

    /// Check if another upstream already owns `interface`.
    pub fn find_interface_conflict(
        &self,
        interface: &str,
        excluding_slug: Option<&str>,
    ) -> Option<&str> {
        self.upstreams
            .iter()
            .find(|u| u.interface == interface && excluding_slug != Some(u.slug.as_str()))
            .map(|u| u.slug.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamError {
    BinaryNotFound(String),
    Validation(String),
    CommandFailed(String),
    Io(String),
}

impl fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpstreamError::BinaryNotFound(bin) => write!(f, "required binary '{}' not found", bin),
            UpstreamError::Validation(msg) => write!(f, "validation error: {}", msg),
            UpstreamError::CommandFailed(msg) => write!(f, "upstream command failed: {}", msg),
            UpstreamError::Io(msg) => write!(f, "io error: {}", msg),
        }
    }
}

impl std::error::Error for UpstreamError {}

/// Abstract upstream tunnel backend (`RealUpstreamBackend` in production, `MockUpstreamBackend` in tests).
pub trait UpstreamBackend: Send + Sync {
    fn bring_up(&self, upstream: &UpstreamConfig, primary_interface: &str)
    -> Result<(), UpstreamError>;
    fn tear_down(
        &self,
        upstream: &UpstreamConfig,
        primary_interface: &str,
    ) -> Result<(), UpstreamError>;
    fn status(&self, upstream: &UpstreamConfig) -> UpstreamRuntimeStatus;
}

/// Auto-detect `ip` binary in PATH and standard Linux locations.
pub fn detect_ip_binary() -> Option<PathBuf> {
    detect_unix_binary("ip", &["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"])
}

pub(crate) fn detect_unix_binary(bin_name: &str, fallbacks: &[&str]) -> Option<PathBuf> {
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join(bin_name);
            if is_exec(&candidate) {
                return Some(candidate);
            }
        }
    }
    fallbacks
        .iter()
        .map(PathBuf::from)
        .find(|p| is_exec(p))
}

fn is_exec(path: &Path) -> bool {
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

fn validate_upstream_config(
    upstream: &UpstreamConfig,
    primary_interface: &str,
) -> Result<Vec<IpNet>, UpstreamError> {
    validate_upstream_slug(&upstream.slug).map_err(|e| UpstreamError::Validation(e.to_string()))?;
    validate_upstream_interface(&upstream.interface, primary_interface)
        .map_err(|e| UpstreamError::Validation(e.to_string()))?;
    validate_table_id(upstream.table_id).map_err(|e| UpstreamError::Validation(e.to_string()))?;
    validate_wg_key("private_key", &upstream.private_key)
        .map_err(|e| UpstreamError::Validation(e.to_string()))?;
    validate_wg_key("peer_public_key", &upstream.peer_public_key)
        .map_err(|e| UpstreamError::Validation(e.to_string()))?;
    if let Some(psk) = &upstream.preshared_key {
        validate_wg_key("preshared_key", psk)
            .map_err(|e| UpstreamError::Validation(e.to_string()))?;
    }
    validate_endpoint(&upstream.endpoint).map_err(|e| UpstreamError::Validation(e.to_string()))?;
    validate_dns_servers(&upstream.dns_servers)
        .map_err(|e| UpstreamError::Validation(e.to_string()))?;
    validate_mtu(u32::from(upstream.mtu)).map_err(|e| UpstreamError::Validation(e.to_string()))?;
    if let Some(ka) = upstream.persistent_keepalive {
        validate_keepalive(u64::from(ka)).map_err(|e| UpstreamError::Validation(e.to_string()))?;
    }
    validate_address_cidr(&upstream.address_cidr)
        .map_err(|e| UpstreamError::Validation(e.to_string()))
}

/// Real Linux upstream WireGuard backend using `ip` and `wg` via `std::process::Command` (zero shell).
#[derive(Debug, Clone)]
pub struct RealUpstreamBackend {
    wg_bin: Option<PathBuf>,
    ip_bin: Option<PathBuf>,
    temp_dir: PathBuf,
}

impl RealUpstreamBackend {
    pub fn new(wg_bin: Option<PathBuf>, ip_bin: Option<PathBuf>, temp_dir: PathBuf) -> Self {
        Self {
            wg_bin,
            ip_bin,
            temp_dir,
        }
    }

    fn require_wg(&self) -> Result<&Path, UpstreamError> {
        self.wg_bin
            .as_deref()
            .ok_or_else(|| UpstreamError::BinaryNotFound("wg".into()))
    }

    fn require_ip(&self) -> Result<&Path, UpstreamError> {
        self.ip_bin
            .as_deref()
            .ok_or_else(|| UpstreamError::BinaryNotFound("ip".into()))
    }

    fn run_checked(bin: &Path, args: &[&str]) -> Result<String, UpstreamError> {
        let output = Command::new(bin).args(args).output().map_err(|e| {
            UpstreamError::Io(format!("failed to invoke '{}': {}", bin.display(), e))
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(UpstreamError::CommandFailed(if stderr.is_empty() {
                format!(
                    "{} {:?} exited with {}",
                    bin.display(),
                    args,
                    output.status
                )
            } else {
                stderr
            }));
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    fn run_best_effort(bin: &Path, args: &[&str]) {
        let _ = Command::new(bin).args(args).output();
    }
}

impl UpstreamBackend for RealUpstreamBackend {
    fn bring_up(
        &self,
        upstream: &UpstreamConfig,
        primary_interface: &str,
    ) -> Result<(), UpstreamError> {
        // 1. Validate every field fail-closed before invoking `ip` or `wg`.
        let nets = validate_upstream_config(upstream, primary_interface)?;
        let wg_bin = self.require_wg()?;
        let ip_bin = self.require_ip()?;

        let iface = upstream.interface.as_str();
        let tid_str = upstream.table_id.to_string();
        let fwmark_hex = format!("0x{:x}", upstream.fwmark);
        let pref_str = rule_pref_for_table(upstream.table_id).to_string();
        let mtu_str = upstream.mtu.to_string();

        // 2. Create the isolated WireGuard link if it does not already exist.
        let link_exists = Command::new(ip_bin)
            .args(["link", "show", "dev", iface])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !link_exists {
            Self::run_checked(ip_bin, &["link", "add", "dev", iface, "type", "wireguard"])?;
        } else if let Ok(existing_peers) = Self::run_checked(wg_bin, &["show", iface, "peers"]) {
            // Prune stale peer public keys on reconfiguration so only the configured peer remains.
            for line in existing_peers.lines() {
                let key = line.trim();
                if !key.is_empty() && key != upstream.peer_public_key {
                    Self::run_best_effort(wg_bin, &["set", iface, "peer", key, "remove"]);
                }
            }
        }

        // 3. Configure WireGuard private key & peer using 0600 TempSecretFile (never argv).
        let priv_guard = TempSecretFile::create_0600(&self.temp_dir, &upstream.private_key)
            .map_err(|e| UpstreamError::Io(e.to_string()))?;
        let psk_guard = if let Some(psk) = &upstream.preshared_key {
            Some(
                TempSecretFile::create_0600(&self.temp_dir, psk)
                    .map_err(|e| UpstreamError::Io(e.to_string()))?,
            )
        } else {
            None
        };

        let mut wg_cmd = Command::new(wg_bin);
        wg_cmd
            .arg("set")
            .arg(iface)
            .arg("private-key")
            .arg(priv_guard.path())
            .args(["peer", &upstream.peer_public_key]);
        if let Some(psk_file) = &psk_guard {
            wg_cmd.arg("preshared-key").arg(psk_file.path());
        }
        wg_cmd.args([
            "endpoint",
            &upstream.endpoint,
            "allowed-ips",
            "0.0.0.0/0,::/0",
        ]);
        if let Some(ka) = upstream.persistent_keepalive
            && ka > 0
        {
            wg_cmd.args(["persistent-keepalive", &ka.to_string()]);
        }

        let wg_out = wg_cmd.output().map_err(|e| {
            UpstreamError::Io(format!("failed to invoke '{}': {}", wg_bin.display(), e))
        })?;
        // Explicitly drop secret guards immediately after `wg set` finishes.
        drop(psk_guard);
        drop(priv_guard);

        if !wg_out.status.success() {
            let stderr = String::from_utf8_lossy(&wg_out.stderr).trim().to_string();
            return Err(UpstreamError::CommandFailed(if stderr.is_empty() {
                format!("wg set {} exited with {}", iface, wg_out.status)
            } else {
                stderr
            }));
        }

        // 4. Assign tunnel interface address(es) and bring link up with configured MTU.
        let mut has_v4 = false;
        let mut has_v6 = false;
        for net in &nets {
            match net {
                IpNet::V4(_) => has_v4 = true,
                IpNet::V6(_) => has_v6 = true,
            }
            let cidr_str = net.to_string();
            Self::run_checked(ip_bin, &["addr", "replace", &cidr_str, "dev", iface])?;
        }
        Self::run_checked(ip_bin, &["link", "set", "dev", iface, "mtu", &mtu_str, "up"])?;

        // 5. Configure isolated routing table default route(s) and fwmark policy rule(s).
        if has_v4 {
            Self::run_checked(
                ip_bin,
                &["-4", "route", "replace", "default", "dev", iface, "table", &tid_str],
            )?;
            Self::run_best_effort(ip_bin, &["-4", "rule", "del", "pref", &pref_str]);
            Self::run_checked(
                ip_bin,
                &[
                    "-4",
                    "rule",
                    "add",
                    "fwmark",
                    &fwmark_hex,
                    "table",
                    &tid_str,
                    "pref",
                    &pref_str,
                ],
            )?;
        }
        if has_v6 {
            Self::run_checked(
                ip_bin,
                &["-6", "route", "replace", "default", "dev", iface, "table", &tid_str],
            )?;
            Self::run_best_effort(ip_bin, &["-6", "rule", "del", "pref", &pref_str]);
            Self::run_checked(
                ip_bin,
                &[
                    "-6",
                    "rule",
                    "add",
                    "fwmark",
                    &fwmark_hex,
                    "table",
                    &tid_str,
                    "pref",
                    &pref_str,
                ],
            )?;
        }

        Ok(())
    }

    fn tear_down(
        &self,
        upstream: &UpstreamConfig,
        primary_interface: &str,
    ) -> Result<(), UpstreamError> {
        // Guard against ever tearing down the adopted primary interface.
        validate_upstream_interface(&upstream.interface, primary_interface)
            .map_err(|e| UpstreamError::Validation(e.to_string()))?;
        validate_table_id(upstream.table_id)
            .map_err(|e| UpstreamError::Validation(e.to_string()))?;

        let ip_bin = self.require_ip()?;
        let iface = upstream.interface.as_str();
        let tid_str = upstream.table_id.to_string();
        let fwmark_hex = format!("0x{:x}", upstream.fwmark);
        let pref_str = rule_pref_for_table(upstream.table_id).to_string();

        // Tear down policy rules, isolated table routes, and interface cleanly (idempotent).
        Self::run_best_effort(
            ip_bin,
            &[
                "-4",
                "rule",
                "del",
                "fwmark",
                &fwmark_hex,
                "table",
                &tid_str,
                "pref",
                &pref_str,
            ],
        );
        Self::run_best_effort(ip_bin, &["-4", "rule", "del", "pref", &pref_str]);
        Self::run_best_effort(
            ip_bin,
            &[
                "-6",
                "rule",
                "del",
                "fwmark",
                &fwmark_hex,
                "table",
                &tid_str,
                "pref",
                &pref_str,
            ],
        );
        Self::run_best_effort(ip_bin, &["-6", "rule", "del", "pref", &pref_str]);
        Self::run_best_effort(ip_bin, &["-4", "route", "flush", "table", &tid_str]);
        Self::run_best_effort(ip_bin, &["-6", "route", "flush", "table", &tid_str]);
        Self::run_best_effort(ip_bin, &["link", "del", "dev", iface]);

        Ok(())
    }

    fn status(&self, upstream: &UpstreamConfig) -> UpstreamRuntimeStatus {
        let Some(wg_bin) = self.wg_bin.as_deref() else {
            return UpstreamRuntimeStatus::default();
        };
        let Ok(output) = Command::new(wg_bin)
            .args(["show", &upstream.interface, "dump"])
            .output()
        else {
            return UpstreamRuntimeStatus::default();
        };
        if !output.status.success() {
            return UpstreamRuntimeStatus::default();
        }
        let Ok(stdout) = String::from_utf8(output.stdout) else {
            return UpstreamRuntimeStatus::default();
        };
        let Ok(dump) = parse_wg_dump(&stdout, unix_now()) else {
            return UpstreamRuntimeStatus::default();
        };

        let peer = dump
            .peers
            .iter()
            .find(|p| p.public_key == upstream.peer_public_key)
            .or_else(|| dump.peers.first());

        match peer {
            Some(p) => UpstreamRuntimeStatus {
                running: true,
                online: p.online,
                latest_handshake: p.latest_handshake,
                rx_bytes: p.rx_bytes,
                tx_bytes: p.tx_bytes,
            },
            None => UpstreamRuntimeStatus {
                running: true,
                online: false,
                latest_handshake: 0,
                rx_bytes: 0,
                tx_bytes: 0,
            },
        }
    }
}

/// Deterministic in-memory mock upstream backend for unit and integration tests.
#[derive(Debug, Default)]
pub struct MockUpstreamBackend {
    state: Mutex<MockUpstreamState>,
}

#[derive(Debug, Default)]
struct MockUpstreamState {
    active: HashMap<String, UpstreamRuntimeStatus>,
    calls: Vec<String>,
    fail_bring_up: HashSet<String>,
}

impl MockUpstreamBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_runtime_status(&self, interface: &str, status: UpstreamRuntimeStatus) {
        let mut guard = self.state.lock().unwrap();
        if status.running {
            guard.active.insert(interface.to_string(), status);
        } else {
            guard.active.remove(interface);
        }
    }

    pub fn set_bring_up_failure(&self, slug: &str, should_fail: bool) {
        let mut guard = self.state.lock().unwrap();
        if should_fail {
            guard.fail_bring_up.insert(slug.to_string());
        } else {
            guard.fail_bring_up.remove(slug);
        }
    }

    pub fn is_running(&self, interface: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .active
            .get(interface)
            .is_some_and(|s| s.running)
    }

    pub fn recorded_calls(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.clone()
    }
}

impl UpstreamBackend for MockUpstreamBackend {
    fn bring_up(
        &self,
        upstream: &UpstreamConfig,
        primary_interface: &str,
    ) -> Result<(), UpstreamError> {
        let _ = validate_upstream_config(upstream, primary_interface)?;
        let mut guard = self.state.lock().unwrap();
        guard.calls.push(format!(
            "bring_up:{}:{}:{}",
            upstream.slug, upstream.interface, upstream.table_id
        ));
        if guard.fail_bring_up.contains(&upstream.slug) {
            guard.active.remove(&upstream.interface);
            return Err(UpstreamError::CommandFailed(format!(
                "simulated bring_up failure for '{}'",
                upstream.slug
            )));
        }
        guard
            .active
            .entry(upstream.interface.clone())
            .and_modify(|s| s.running = true)
            .or_insert(UpstreamRuntimeStatus {
                running: true,
                online: true,
                latest_handshake: unix_now(),
                rx_bytes: 0,
                tx_bytes: 0,
            });
        Ok(())
    }

    fn tear_down(
        &self,
        upstream: &UpstreamConfig,
        primary_interface: &str,
    ) -> Result<(), UpstreamError> {
        validate_upstream_interface(&upstream.interface, primary_interface)
            .map_err(|e| UpstreamError::Validation(e.to_string()))?;
        validate_table_id(upstream.table_id)
            .map_err(|e| UpstreamError::Validation(e.to_string()))?;
        let mut guard = self.state.lock().unwrap();
        guard.calls.push(format!(
            "tear_down:{}:{}:{}",
            upstream.slug, upstream.interface, upstream.table_id
        ));
        guard.active.remove(&upstream.interface);
        Ok(())
    }

    fn status(&self, upstream: &UpstreamConfig) -> UpstreamRuntimeStatus {
        self.state
            .lock()
            .unwrap()
            .active
            .get(&upstream.interface)
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    fn key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    fn sample_upstream(slug: &str, table_id: u32) -> UpstreamConfig {
        UpstreamConfig {
            slug: slug.into(),
            interface: default_interface_for_table(table_id),
            table_id,
            fwmark: fwmark_for_table(table_id),
            private_key: key(11),
            address_cidr: "10.200.0.2/32".into(),
            peer_public_key: key(22),
            preshared_key: Some(key(33)),
            endpoint: "198.51.100.10:1337".into(),
            dns_servers: vec!["10.0.0.243".into()],
            mtu: 1420,
            persistent_keepalive: Some(25),
            kill_switch: true,
            enabled: true,
        }
    }

    #[test]
    fn debug_and_public_status_never_expose_secrets() {
        let up = sample_upstream("pia-uk", 201);
        let dbg = format!("{:?}", up);
        assert!(!dbg.contains(&up.private_key));
        assert!(!dbg.contains(up.preshared_key.as_ref().unwrap()));
        assert!(dbg.contains("[REDACTED]"));

        let pub_status =
            UpstreamPublicStatus::from_config_and_runtime(&up, &UpstreamRuntimeStatus::default());
        let json = serde_json::to_string(&pub_status).unwrap();
        assert!(!json.contains(&up.private_key));
        assert!(!json.contains(up.preshared_key.as_ref().unwrap()));
        assert_eq!(pub_status.fwmark, 0x201);
        assert_eq!(pub_status.interface, "wgu201");
    }

    #[test]
    fn upstream_store_roundtrip_0600_and_auto_table_allocation() {
        let mut rand_bytes = [0u8; 6];
        getrandom::fill(&mut rand_bytes).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "walkabout-vpn-upstore-{}",
            hex::encode(rand_bytes)
        ));
        let path = dir.join("upstreams.json");

        let mut store = UpstreamStore::load(&path).unwrap();
        assert_eq!(store.allocate_table_id(None).unwrap(), 201);
        store.upsert(sample_upstream("pia-uk", 201));
        assert_eq!(store.allocate_table_id(None).unwrap(), 202);
        assert_eq!(store.allocate_table_id(Some("pia-uk")).unwrap(), 201);
        assert_eq!(store.find_table_conflict(201, None), Some("pia-uk"));
        assert_eq!(store.find_table_conflict(201, Some("pia-uk")), None);

        store.save_atomic(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let reloaded = UpstreamStore::load(&path).unwrap();
        assert_eq!(reloaded.upstreams.len(), 1);
        assert_eq!(reloaded.get("pia-uk").unwrap().table_id, 201);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mock_backend_blocks_primary_interface_and_tracks_lifecycle() {
        let backend = MockUpstreamBackend::new();
        let mut bad = sample_upstream("bad", 201);
        bad.interface = "wg0".into();
        assert!(backend.bring_up(&bad, "wg0").is_err());
        assert!(backend.tear_down(&bad, "wg0").is_err());

        let ok = sample_upstream("pia-uk", 201);
        backend.bring_up(&ok, "wg0").unwrap();
        assert!(backend.is_running("wgu201"));
        assert!(backend.status(&ok).running);

        backend.tear_down(&ok, "wg0").unwrap();
        assert!(!backend.is_running("wgu201"));
        assert!(!backend.status(&ok).running);
    }
}
