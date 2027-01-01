// WireGuard backend abstraction, `wg show dump` parser, non-destructive `wg set` execution,
// and in-memory mock backend for deterministic unit and integration tests.
// CRITICAL INVARIANT: Never invokes `sh -c`, never invokes `wg-quick`, never passes PSK on argv,
// and never restarts or tears down an adopted WireGuard interface.

use crate::validate::{
    validate_allowed_ips, validate_interface_name, validate_keepalive, validate_wg_key,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Handshake freshness threshold in seconds for marking a peer `online: true`.
pub const PEER_ONLINE_WINDOW_SECS: u64 = 180;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WgInterfaceInfo {
    pub public_key: Option<String>,
    pub listen_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fwmark: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WgPeerDump {
    pub public_key: String,
    pub has_preshared_key: bool,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    pub latest_handshake: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub persistent_keepalive: Option<u16>,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WgDump {
    pub interface: WgInterfaceInfo,
    pub peers: Vec<WgPeerDump>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgPeerSet {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WgError {
    BinaryNotFound,
    Validation(String),
    CommandFailed(String),
    ParseError(String),
    Io(String),
}

impl std::fmt::Display for WgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WgError::BinaryNotFound => write!(f, "wireguard `wg` binary not found"),
            WgError::Validation(m) => write!(f, "validation error: {}", m),
            WgError::CommandFailed(m) => write!(f, "wg command failed: {}", m),
            WgError::ParseError(m) => write!(f, "wg output parse error: {}", m),
            WgError::Io(m) => write!(f, "io error: {}", m),
        }
    }
}

impl std::error::Error for WgError {}

/// Abstract WireGuard control backend (`RealWgBackend` in production, `MockWgBackend` in tests).
pub trait WgBackend: Send + Sync {
    fn show_dump(&self, interface: &str) -> Result<WgDump, WgError>;
    fn set_peer(&self, interface: &str, spec: &WgPeerSet) -> Result<(), WgError>;
    fn remove_peer(&self, interface: &str, public_key: &str) -> Result<(), WgError>;
    fn interface_exists(&self, interface: &str) -> bool {
        self.show_dump(interface).is_ok()
    }
    fn wg_binary_path(&self) -> Option<PathBuf>;
}

/// RAII guard for temporary 0600 secret files passed to `wg set ... private-key|preshared-key <file>`.
/// Always overwrites contents with zeroes and unlinks the file on drop.
pub struct TempSecretFile {
    path: PathBuf,
    len: usize,
}

impl TempSecretFile {
    pub fn create_0600(dir: &Path, secret: &str) -> Result<Self, WgError> {
        fs::create_dir_all(dir)
            .map_err(|e| WgError::Io(format!("failed to create temp dir '{}': {}", dir.display(), e)))?;
        let mut rand_bytes = [0u8; 12];
        getrandom::fill(&mut rand_bytes)
            .map_err(|e| WgError::Io(format!("csprng error: {}", e)))?;
        let path = dir.join(format!(
            ".wg-secret-{}-{}.tmp",
            std::process::id(),
            hex::encode(rand_bytes)
        ));

        let payload = format!("{}\n", secret);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&path)
            .map_err(|e| WgError::Io(format!("failed to create temp secret file: {}", e)))?;

        if let Err(e) = file.write_all(payload.as_bytes()).and_then(|_| file.flush()) {
            let _ = fs::remove_file(&path);
            return Err(WgError::Io(format!("failed to write temp secret file: {}", e)));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }

        Ok(Self {
            path,
            len: payload.len(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempSecretFile {
    fn drop(&mut self) {
        // Overwrite with zeroes before unlinking to reduce residual secret exposure on disk.
        if let Ok(mut file) = fs::OpenOptions::new().write(true).open(&self.path) {
            let zeroes = vec![0u8; self.len.max(64)];
            let _ = file.write_all(&zeroes);
            let _ = file.flush();
        }
        let _ = fs::remove_file(&self.path);
    }
}

/// Real WireGuard backend invoking `wg` directly via `std::process::Command` (zero shell).
#[derive(Debug, Clone)]
pub struct RealWgBackend {
    wg_bin: Option<PathBuf>,
    temp_dir: PathBuf,
}

impl RealWgBackend {
    pub fn new(wg_bin: Option<PathBuf>, temp_dir: PathBuf) -> Self {
        Self { wg_bin, temp_dir }
    }

    fn require_bin(&self) -> Result<&Path, WgError> {
        self.wg_bin.as_deref().ok_or(WgError::BinaryNotFound)
    }
}

impl WgBackend for RealWgBackend {
    fn show_dump(&self, interface: &str) -> Result<WgDump, WgError> {
        validate_interface_name(interface).map_err(|e| WgError::Validation(e.to_string()))?;
        let bin = self.require_bin()?;
        let output = Command::new(bin)
            .args(["show", interface, "dump"])
            .output()
            .map_err(|e| WgError::Io(format!("failed to invoke '{}': {}", bin.display(), e)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(WgError::CommandFailed(if stderr.is_empty() {
                format!("wg show {} dump exited with {}", interface, output.status)
            } else {
                stderr
            }));
        }

        let stdout = String::from_utf8(output.stdout)
            .map_err(|e| WgError::ParseError(format!("non-UTF8 output from wg: {}", e)))?;
        parse_wg_dump(&stdout, unix_now())
    }

    fn set_peer(&self, interface: &str, spec: &WgPeerSet) -> Result<(), WgError> {
        // 1. Fail-closed validation of all parameters before spawning `wg`.
        validate_interface_name(interface).map_err(|e| WgError::Validation(e.to_string()))?;
        validate_wg_key("public_key", &spec.public_key)
            .map_err(|e| WgError::Validation(e.to_string()))?;
        if let Some(psk) = &spec.preshared_key {
            validate_wg_key("preshared_key", psk)
                .map_err(|e| WgError::Validation(e.to_string()))?;
        }
        let nets = validate_allowed_ips(&spec.allowed_ips)
            .map_err(|e| WgError::Validation(e.to_string()))?;
        if let Some(ka) = spec.persistent_keepalive {
            validate_keepalive(u64::from(ka)).map_err(|e| WgError::Validation(e.to_string()))?;
        }

        let bin = self.require_bin()?;

        // 2. Materialize preshared key in a private 0600 temp file (never passed on CLI argv).
        let _psk_guard = if let Some(psk) = &spec.preshared_key {
            Some(TempSecretFile::create_0600(&self.temp_dir, psk)?)
        } else {
            None
        };

        // 3. Build argv directly without any shell interpolation.
        let allowed_csv = nets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut cmd = Command::new(bin);
        cmd.args(["set", interface, "peer", &spec.public_key]);
        if let Some(guard) = &_psk_guard {
            cmd.arg("preshared-key").arg(guard.path());
        }
        cmd.args(["allowed-ips", &allowed_csv]);
        if let Some(ka) = spec.persistent_keepalive {
            cmd.args(["persistent-keepalive", &ka.to_string()]);
        }

        let output = cmd
            .output()
            .map_err(|e| WgError::Io(format!("failed to invoke '{}': {}", bin.display(), e)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(WgError::CommandFailed(if stderr.is_empty() {
                format!("wg set exited with {}", output.status)
            } else {
                stderr
            }));
        }
        Ok(())
    }

    fn remove_peer(&self, interface: &str, public_key: &str) -> Result<(), WgError> {
        validate_interface_name(interface).map_err(|e| WgError::Validation(e.to_string()))?;
        validate_wg_key("public_key", public_key)
            .map_err(|e| WgError::Validation(e.to_string()))?;
        let bin = self.require_bin()?;

        let output = Command::new(bin)
            .args(["set", interface, "peer", public_key, "remove"])
            .output()
            .map_err(|e| WgError::Io(format!("failed to invoke '{}': {}", bin.display(), e)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(WgError::CommandFailed(if stderr.is_empty() {
                format!("wg set remove exited with {}", output.status)
            } else {
                stderr
            }));
        }
        Ok(())
    }

    fn wg_binary_path(&self) -> Option<PathBuf> {
        self.wg_bin.clone()
    }
}

/// Parse tab-separated output of `wg show <iface> dump`.
/// Private key (column 0 of line 1) and preshared keys (column 1 of peer lines) are NEVER stored.
pub fn parse_wg_dump(raw: &str, now_epoch: u64) -> Result<WgDump, WgError> {
    let mut lines = raw.lines().filter(|l| !l.trim().is_empty());
    let first = lines
        .next()
        .ok_or_else(|| WgError::ParseError("empty wg show dump output".into()))?;

    let iface_cols: Vec<&str> = first.split('\t').collect();
    if iface_cols.len() < 4 {
        return Err(WgError::ParseError(format!(
            "expected 4 tab-separated interface columns, got {}",
            iface_cols.len()
        )));
    }

    // Column 0 is the server private key; intentionally discarded immediately.
    let public_key = none_to_opt(iface_cols[1]);
    let listen_port = match iface_cols[2] {
        "" | "0" | "(none)" => None,
        v => Some(
            v.parse::<u16>()
                .map_err(|_| WgError::ParseError(format!("invalid listen_port '{}'", v)))?,
        ),
    };
    let fwmark = match iface_cols[3] {
        "" | "off" | "(none)" => None,
        v => Some(v.to_string()),
    };

    let mut peers = Vec::new();
    for line in lines {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 8 {
            return Err(WgError::ParseError(format!(
                "expected 8 tab-separated peer columns, got {}",
                cols.len()
            )));
        }

        let peer_pub = cols[0].to_string();
        let has_preshared_key = !cols[1].is_empty() && cols[1] != "(none)";
        let endpoint = none_to_opt(cols[2]);
        let allowed_ips = if cols[3].is_empty() || cols[3] == "(none)" {
            Vec::new()
        } else {
            cols[3]
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect()
        };
        let latest_handshake = cols[4]
            .parse::<u64>()
            .map_err(|_| WgError::ParseError(format!("invalid latest_handshake '{}'", cols[4])))?;
        let rx_bytes = cols[5]
            .parse::<u64>()
            .map_err(|_| WgError::ParseError(format!("invalid rx_bytes '{}'", cols[5])))?;
        let tx_bytes = cols[6]
            .parse::<u64>()
            .map_err(|_| WgError::ParseError(format!("invalid tx_bytes '{}'", cols[6])))?;
        let persistent_keepalive = match cols[7] {
            "" | "off" | "0" | "(none)" => None,
            v => Some(v.parse::<u16>().map_err(|_| {
                WgError::ParseError(format!("invalid persistent_keepalive '{}'", v))
            })?),
        };
        let online = latest_handshake > 0
            && now_epoch.saturating_sub(latest_handshake) < PEER_ONLINE_WINDOW_SECS;

        peers.push(WgPeerDump {
            public_key: peer_pub,
            has_preshared_key,
            endpoint,
            allowed_ips,
            latest_handshake,
            rx_bytes,
            tx_bytes,
            persistent_keepalive,
            online,
        });
    }

    Ok(WgDump {
        interface: WgInterfaceInfo {
            public_key,
            listen_port,
            fwmark,
        },
        peers,
    })
}

fn none_to_opt(raw: &str) -> Option<String> {
    if raw.is_empty() || raw == "(none)" {
        None
    } else {
        Some(raw.to_string())
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Inspect OS IPv4 and IPv6 packet forwarding sysctls on Linux.
pub fn read_ip_forward() -> (Option<bool>, Option<bool>) {
    #[cfg(target_os = "linux")]
    {
        let read_flag = |path: &str| -> Option<bool> {
            let s = fs::read_to_string(path).ok()?;
            match s.trim() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            }
        };
        (
            read_flag("/proc/sys/net/ipv4/ip_forward"),
            read_flag("/proc/sys/net/ipv6/conf/all/forwarding"),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        (None, None)
    }
}

/// In-memory WireGuard backend for unit and integration tests.
#[derive(Debug, Default)]
pub struct MockWgBackend {
    state: Mutex<MockWgState>,
}

#[derive(Debug, Default)]
struct MockWgState {
    interfaces: HashMap<String, MockInterface>,
    calls: Vec<String>,
}

#[derive(Debug, Clone)]
struct MockInterface {
    info: WgInterfaceInfo,
    peers: Vec<WgPeerDump>,
}

impl MockWgBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seed_interface(
        &self,
        interface: &str,
        public_key: &str,
        listen_port: u16,
        peers: Vec<WgPeerDump>,
    ) {
        let mut guard = self.state.lock().unwrap();
        guard.interfaces.insert(
            interface.to_string(),
            MockInterface {
                info: WgInterfaceInfo {
                    public_key: Some(public_key.to_string()),
                    listen_port: Some(listen_port),
                    fwmark: None,
                },
                peers,
            },
        );
    }

    pub fn recorded_calls(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.clone()
    }
}

impl WgBackend for MockWgBackend {
    fn show_dump(&self, interface: &str) -> Result<WgDump, WgError> {
        validate_interface_name(interface).map_err(|e| WgError::Validation(e.to_string()))?;
        let guard = self.state.lock().unwrap();
        let iface = guard
            .interfaces
            .get(interface)
            .ok_or_else(|| WgError::CommandFailed(format!("interface '{}' not found", interface)))?;
        Ok(WgDump {
            interface: iface.info.clone(),
            peers: iface.peers.clone(),
        })
    }

    fn set_peer(&self, interface: &str, spec: &WgPeerSet) -> Result<(), WgError> {
        validate_interface_name(interface).map_err(|e| WgError::Validation(e.to_string()))?;
        validate_wg_key("public_key", &spec.public_key)
            .map_err(|e| WgError::Validation(e.to_string()))?;
        if let Some(psk) = &spec.preshared_key {
            validate_wg_key("preshared_key", psk)
                .map_err(|e| WgError::Validation(e.to_string()))?;
        }
        let nets = validate_allowed_ips(&spec.allowed_ips)
            .map_err(|e| WgError::Validation(e.to_string()))?;
        let normalized_ips: Vec<String> = nets.into_iter().map(|n| n.to_string()).collect();

        let mut guard = self.state.lock().unwrap();
        guard
            .calls
            .push(format!("set_peer:{}:{}", interface, spec.public_key));
        let iface = guard
            .interfaces
            .get_mut(interface)
            .ok_or_else(|| WgError::CommandFailed(format!("interface '{}' not found", interface)))?;

        if let Some(existing) = iface
            .peers
            .iter_mut()
            .find(|p| p.public_key == spec.public_key)
        {
            existing.allowed_ips = normalized_ips;
            if spec.preshared_key.is_some() {
                existing.has_preshared_key = true;
            }
            if let Some(ka) = spec.persistent_keepalive {
                existing.persistent_keepalive = if ka == 0 { None } else { Some(ka) };
            }
        } else {
            iface.peers.push(WgPeerDump {
                public_key: spec.public_key.clone(),
                has_preshared_key: spec.preshared_key.is_some(),
                endpoint: None,
                allowed_ips: normalized_ips,
                latest_handshake: 0,
                rx_bytes: 0,
                tx_bytes: 0,
                persistent_keepalive: spec.persistent_keepalive.filter(|&k| k > 0),
                online: false,
            });
        }
        Ok(())
    }

    fn remove_peer(&self, interface: &str, public_key: &str) -> Result<(), WgError> {
        validate_interface_name(interface).map_err(|e| WgError::Validation(e.to_string()))?;
        validate_wg_key("public_key", public_key)
            .map_err(|e| WgError::Validation(e.to_string()))?;
        let mut guard = self.state.lock().unwrap();
        guard
            .calls
            .push(format!("remove_peer:{}:{}", interface, public_key));
        let iface = guard
            .interfaces
            .get_mut(interface)
            .ok_or_else(|| WgError::CommandFailed(format!("interface '{}' not found", interface)))?;
        iface.peers.retain(|p| p.public_key != public_key);
        Ok(())
    }

    fn wg_binary_path(&self) -> Option<PathBuf> {
        Some(PathBuf::from("/usr/bin/wg"))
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

    #[test]
    fn parse_wg_dump_parses_interface_and_peers_and_online_threshold() {
        let now = 1_700_000_500u64;
        let server_priv = key(1);
        let server_pub = key(2);
        let peer_online = key(3);
        let peer_stale = key(4);
        let peer_never = key(5);
        let psk = key(6);

        let raw = format!(
            "{priv}\t{pubk}\t51820\toff\n\
             {p1}\t{psk}\t198.51.100.10:54321\t10.10.0.2/32,fd00::2/128\t{hs_ok}\t1024\t2048\t25\n\
             {p2}\t(none)\t(none)\t10.10.0.3/32\t{hs_old}\t100\t200\toff\n\
             {p3}\t(none)\t(none)\t(none)\t0\t0\t0\t0\n",
            priv = server_priv,
            pubk = server_pub,
            p1 = peer_online,
            psk = psk,
            hs_ok = now - 60,
            p2 = peer_stale,
            hs_old = now - 180,
            p3 = peer_never,
        );

        let dump = parse_wg_dump(&raw, now).unwrap();
        assert_eq!(dump.interface.public_key.as_deref(), Some(server_pub.as_str()));
        assert_eq!(dump.interface.listen_port, Some(51820));
        assert_eq!(dump.interface.fwmark, None);

        // Verify private key and PSK are nowhere in serialized JSON
        let json = serde_json::to_string(&dump).unwrap();
        assert!(!json.contains(&server_priv));
        assert!(!json.contains(&psk));

        assert_eq!(dump.peers.len(), 3);
        assert!(dump.peers[0].online);
        assert!(dump.peers[0].has_preshared_key);
        assert_eq!(dump.peers[0].endpoint.as_deref(), Some("198.51.100.10:54321"));
        assert_eq!(dump.peers[0].allowed_ips, vec!["10.10.0.2/32", "fd00::2/128"]);
        assert_eq!(dump.peers[0].rx_bytes, 1024);
        assert_eq!(dump.peers[0].tx_bytes, 2048);
        assert_eq!(dump.peers[0].persistent_keepalive, Some(25));

        // Exactly 180s ago is NOT < 180s -> offline
        assert!(!dump.peers[1].online);
        assert!(!dump.peers[1].has_preshared_key);
        assert_eq!(dump.peers[1].endpoint, None);
        assert_eq!(dump.peers[1].persistent_keepalive, None);

        // Handshake 0 -> offline, empty allowed_ips
        assert!(!dump.peers[2].online);
        assert!(dump.peers[2].allowed_ips.is_empty());
    }

    #[test]
    fn parse_wg_dump_rejects_malformed_lines() {
        assert!(parse_wg_dump("", 1000).is_err());
        assert!(parse_wg_dump("only_two\tcols\n", 1000).is_err());
        assert!(parse_wg_dump("a\tb\tnotaport\toff\n", 1000).is_err());
        assert!(parse_wg_dump("a\tb\t51820\toff\nshort\tpeer\n", 1000).is_err());
    }

    #[test]
    fn temp_secret_file_is_0600_and_deleted_on_drop() {
        let dir = std::env::temp_dir().join(format!("walkabout-vpn-psk-test-{}", std::process::id()));
        let secret = key(9);
        let path_copy;
        {
            let guard = TempSecretFile::create_0600(&dir, &secret).unwrap();
            path_copy = guard.path().to_path_buf();
            assert!(path_copy.exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&path_copy).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }
        assert!(!path_copy.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
