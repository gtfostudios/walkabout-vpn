// Versioned HTTP/1.1 JSON Control API (`/v1/*`).
// Shared handler invoked identically by the Unix Socket listener (local trust via 0660 mode),
// Windows Named Pipe listener (local trust via DACL), and Remote HTTPS TLS listener (Bearer + CIDR).

use crate::auth::{extract_bearer_token, is_ip_allowed, verify_bearer_token};
use crate::config::Config;
use crate::config_file::{PeerUpsert, WgConfigDocument, WgConfigMetadata};
use crate::paused::{PausedPeer, PausedPeerPublic, PausedPeerStore};
use crate::validate::{
    validate_allowed_ips, validate_cidr_list, validate_comment, validate_keepalive, validate_wg_key,
};
use crate::wireguard::{WgBackend, WgPeerDump, WgPeerSet, read_ip_forward, unix_now};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Maximum request body size accepted by the control API (1 MiB).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    UnixSocket,
    NamedPipe,
    RemoteHttps,
}

#[derive(Debug, Clone)]
pub struct RequestContext {
    pub transport: TransportKind,
    pub peer_ip: Option<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct ApiRequest {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ApiResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl ApiResponse {
    pub fn json(status: u16, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
        Self { status, body }
    }

    pub fn error(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self::json(
            status,
            &json!({
                "ok": false,
                "error": code,
                "message": message.into(),
            }),
        )
    }
}

pub struct ApiState {
    pub config: Config,
    pub backend: Arc<dyn WgBackend>,
    pub paused_peers_path: PathBuf,
    pub allowed_cidrs: Vec<IpNet>,
    pub started_at: Instant,
    /// Serializes WireGuard live + `wg0.conf` + `paused-peers.json` mutations to avoid races.
    mutation_lock: Mutex<()>,
}

impl ApiState {
    pub fn new(
        config: Config,
        backend: Arc<dyn WgBackend>,
        paused_peers_path: PathBuf,
    ) -> Result<Self, String> {
        let allowed_cidrs =
            validate_cidr_list(&config.remote.allowed_cidrs).map_err(|e| e.to_string())?;
        Ok(Self {
            config,
            backend,
            paused_peers_path,
            allowed_cidrs,
            started_at: Instant::now(),
            mutation_lock: Mutex::new(()),
        })
    }
}

#[derive(Debug, Serialize)]
struct EnrichedPeer {
    public_key: String,
    has_preshared_key: bool,
    endpoint: Option<String>,
    allowed_ips: Vec<String>,
    latest_handshake: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    persistent_keepalive: Option<u16>,
    online: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpsertPeerRequest {
    public_key: String,
    #[serde(default)]
    preshared_key: Option<String>,
    allowed_ips: Vec<String>,
    #[serde(default)]
    persistent_keepalive: Option<u64>,
    #[serde(default)]
    comment: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PeerKeyRequest {
    public_key: String,
}

#[derive(Debug, Deserialize)]
struct SyncPeersRequest {
    peers: Vec<UpsertPeerRequest>,
    #[serde(default)]
    prune: bool,
}

/// Dispatch an API request after enforcing transport-level auth and CIDR policy.
pub fn handle_request(state: &ApiState, req: ApiRequest, ctx: RequestContext) -> ApiResponse {
    // 1. Enforce Remote HTTPS security policy (CIDR allowlist + constant-time Bearer token).
    if ctx.transport == TransportKind::RemoteHttps {
        if let Some(ip) = ctx.peer_ip {
            if !is_ip_allowed(ip, &state.allowed_cidrs) {
                return ApiResponse::error(
                    403,
                    "ip_not_allowed",
                    "client IP address is not in remote.allowed_cidrs",
                );
            }
        } else if !state.allowed_cidrs.is_empty() {
            return ApiResponse::error(403, "ip_not_allowed", "unable to determine client IP");
        }

        let Some(expected_hash) = state.config.remote.token_sha256.as_deref() else {
            return ApiResponse::error(
                401,
                "unauthorized",
                "remote bearer token hash is not configured",
            );
        };
        let presented = req
            .authorization
            .as_deref()
            .and_then(extract_bearer_token);
        let Some(token) = presented else {
            return ApiResponse::error(401, "unauthorized", "missing or malformed Bearer token");
        };
        if !verify_bearer_token(token, expected_hash) {
            return ApiResponse::error(401, "unauthorized", "invalid Bearer token");
        }
    }

    // 2. Strip query string and route exact versioned `/v1/*` endpoints.
    let path = req.path.split('?').next().unwrap_or(&req.path);
    match (req.method.as_str(), path) {
        ("GET", "/v1/health") => handle_health(state),
        ("GET", "/v1/status") => handle_status(state),
        ("GET", "/v1/peers") => handle_list_peers(state),
        ("POST", "/v1/adopt") => handle_adopt(state),
        ("POST", "/v1/peers") => handle_upsert_peer(state, &req.body),
        ("POST", "/v1/peers/remove") => handle_remove_peer(state, &req.body),
        ("POST", "/v1/peers/pause") => handle_pause_peer(state, &req.body),
        ("POST", "/v1/peers/resume") => handle_resume_peer(state, &req.body),
        ("POST", "/v1/peers/sync") => handle_sync_peers(state, &req.body),
        _ => ApiResponse::error(404, "not_found", format!("unknown route {} {}", req.method, path)),
    }
}

fn handle_health(state: &ApiState) -> ApiResponse {
    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "uptime_secs": state.started_at.elapsed().as_secs(),
        }),
    )
}

fn handle_status(state: &ApiState) -> ApiResponse {
    let iface = &state.config.interface;
    let dump = state.backend.show_dump(iface).ok();
    let cfg_meta = WgConfigDocument::load(&state.config.config_path)
        .ok()
        .map(|d| d.metadata());
    let (ip_forward_v4, ip_forward_v6) = read_ip_forward();

    let running = dump.is_some();
    let public_key = dump.as_ref().and_then(|d| d.interface.public_key.clone());
    let listen_port = dump
        .as_ref()
        .and_then(|d| d.interface.listen_port)
        .or_else(|| cfg_meta.as_ref().and_then(|m| m.listen_port));
    let address_cidr = cfg_meta
        .as_ref()
        .and_then(|m| m.addresses.first().cloned());
    let peer_count = dump.as_ref().map(|d| d.peers.len()).unwrap_or(0);
    let active_peer_count = dump
        .as_ref()
        .map(|d| d.peers.iter().filter(|p| p.online).count())
        .unwrap_or(0);

    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "interface": iface,
            "running": running,
            "adopted": state.config.adopt_existing,
            "public_key": public_key,
            "listen_port": listen_port,
            "address_cidr": address_cidr,
            "peer_count": peer_count,
            "active_peer_count": active_peer_count,
            "ip_forward_v4": ip_forward_v4,
            "ip_forward_v6": ip_forward_v6,
        }),
    )
}

fn handle_list_peers(state: &ApiState) -> ApiResponse {
    let iface = &state.config.interface;
    let dump = match state.backend.show_dump(iface) {
        Ok(d) => d,
        Err(e) => {
            return ApiResponse::error(503, "interface_unavailable", e.to_string());
        }
    };

    let comment_map = load_peer_comments(&state.config.config_path);
    let peers = enrich_peers(&dump.peers, &comment_map);
    let paused_peers: Vec<PausedPeerPublic> = PausedPeerStore::load(&state.paused_peers_path)
        .map(|s| s.public_views())
        .unwrap_or_default();

    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "interface": iface,
            "peers": peers,
            "paused_peers": paused_peers,
        }),
    )
}

/// Strictly read-only gateway adoption snapshot (NEVER modifies `wg0` or `wg0.conf`).
fn handle_adopt(state: &ApiState) -> ApiResponse {
    let iface = &state.config.interface;
    let dump = state.backend.show_dump(iface).ok();
    let config_exists = state.config.config_path.exists();
    let doc = if config_exists {
        WgConfigDocument::load(&state.config.config_path).ok()
    } else {
        None
    };

    let cfg_meta: WgConfigMetadata = doc.as_ref().map(|d| d.metadata()).unwrap_or_default();
    let comment_map: HashMap<String, String> = doc
        .as_ref()
        .map(|d| {
            d.peers()
                .into_iter()
                .filter_map(|p| p.comment.map(|c| (p.public_key, c)))
                .collect()
        })
        .unwrap_or_default();

    let running = dump.is_some();
    let public_key = dump.as_ref().and_then(|d| d.interface.public_key.clone());
    let listen_port = dump
        .as_ref()
        .and_then(|d| d.interface.listen_port)
        .or(cfg_meta.listen_port);
    let address_cidr = cfg_meta.addresses.first().cloned();
    let peers = dump
        .as_ref()
        .map(|d| enrich_peers(&d.peers, &comment_map))
        .unwrap_or_default();
    let paused_peers: Vec<PausedPeerPublic> = PausedPeerStore::load(&state.paused_peers_path)
        .map(|s| s.public_views())
        .unwrap_or_default();
    let (ip_forward_v4, ip_forward_v6) = read_ip_forward();

    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "adopted": state.config.adopt_existing,
            "interface": iface,
            "running": running,
            "public_key": public_key,
            "listen_port": listen_port,
            "address_cidr": address_cidr,
            "config_path": state.config.config_path.display().to_string(),
            "config_exists": config_exists,
            "config_metadata": cfg_meta,
            "ip_forward_v4": ip_forward_v4,
            "ip_forward_v6": ip_forward_v6,
            "peers": peers,
            "paused_peers": paused_peers,
        }),
    )
}

fn handle_upsert_peer(state: &ApiState, body: &[u8]) -> ApiResponse {
    let payload: UpsertPeerRequest = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => return ApiResponse::error(400, "invalid_json", e.to_string()),
    };

    // 1. Validate all peer fields fail-closed before taking lock or mutating state.
    let validated = match validate_upsert_request(&payload) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let _guard = state.mutation_lock.lock().unwrap();

    // 2. Apply live to WireGuard interface via `wg set` (zero tunnel interruption).
    let wg_spec = WgPeerSet {
        public_key: validated.public_key.clone(),
        preshared_key: validated.preshared_key.clone(),
        allowed_ips: validated.allowed_ips.clone(),
        persistent_keepalive: validated.persistent_keepalive,
    };
    if let Err(e) = state.backend.set_peer(&state.config.interface, &wg_spec) {
        return ApiResponse::error(500, "wg_set_failed", e.to_string());
    }

    // 3. Persist surgically & atomically to `wg0.conf` if it exists.
    let mut persisted = false;
    if state.config.config_path.exists() {
        let mut doc = match WgConfigDocument::load(&state.config.config_path) {
            Ok(d) => d,
            Err(e) => return ApiResponse::error(500, "config_read_failed", e),
        };
        if let Err(e) = doc.upsert_peer(&validated) {
            return ApiResponse::error(400, "validation_failed", e);
        }
        if let Err(e) = doc.save_atomic(&state.config.config_path) {
            return ApiResponse::error(500, "config_write_failed", e);
        }
        persisted = true;
    }

    // 4. Clear any stale paused record for the same public key.
    if let Ok(mut paused) = PausedPeerStore::load(&state.paused_peers_path)
        && paused.remove(&validated.public_key).is_some()
    {
        let _ = paused.save_atomic(&state.paused_peers_path);
    }

    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "action": "upserted",
            "public_key": validated.public_key,
            "allowed_ips": validated.allowed_ips,
            "persisted": persisted,
        }),
    )
}

fn handle_remove_peer(state: &ApiState, body: &[u8]) -> ApiResponse {
    let payload: PeerKeyRequest = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => return ApiResponse::error(400, "invalid_json", e.to_string()),
    };
    if let Err(e) = validate_wg_key("public_key", &payload.public_key) {
        return ApiResponse::error(400, "validation_failed", e.to_string());
    }

    let _guard = state.mutation_lock.lock().unwrap();

    if let Err(e) = state
        .backend
        .remove_peer(&state.config.interface, &payload.public_key)
    {
        return ApiResponse::error(500, "wg_remove_failed", e.to_string());
    }

    let mut removed_from_config = false;
    if state.config.config_path.exists() {
        let mut doc = match WgConfigDocument::load(&state.config.config_path) {
            Ok(d) => d,
            Err(e) => return ApiResponse::error(500, "config_read_failed", e),
        };
        match doc.remove_peer(&payload.public_key) {
            Ok(true) => {
                if let Err(e) = doc.save_atomic(&state.config.config_path) {
                    return ApiResponse::error(500, "config_write_failed", e);
                }
                removed_from_config = true;
            }
            Ok(false) => {}
            Err(e) => return ApiResponse::error(400, "validation_failed", e),
        }
    }

    let mut removed_from_paused = false;
    if let Ok(mut paused) = PausedPeerStore::load(&state.paused_peers_path)
        && paused.remove(&payload.public_key).is_some()
    {
        if let Err(e) = paused.save_atomic(&state.paused_peers_path) {
            return ApiResponse::error(500, "paused_store_write_failed", e);
        }
        removed_from_paused = true;
    }

    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "action": "removed",
            "public_key": payload.public_key,
            "removed_from_config": removed_from_config,
            "removed_from_paused": removed_from_paused,
        }),
    )
}

fn handle_pause_peer(state: &ApiState, body: &[u8]) -> ApiResponse {
    let payload: PeerKeyRequest = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => return ApiResponse::error(400, "invalid_json", e.to_string()),
    };
    if let Err(e) = validate_wg_key("public_key", &payload.public_key) {
        return ApiResponse::error(400, "validation_failed", e.to_string());
    }

    let _guard = state.mutation_lock.lock().unwrap();

    // 1. Check if peer is already paused (idempotent).
    let mut paused_store = match PausedPeerStore::load(&state.paused_peers_path) {
        Ok(s) => s,
        Err(e) => return ApiResponse::error(500, "paused_store_read_failed", e),
    };
    if paused_store.get(&payload.public_key).is_some() {
        return ApiResponse::json(
            200,
            &json!({
                "ok": true,
                "action": "paused",
                "public_key": payload.public_key,
                "already_paused": true,
            }),
        );
    }

    // 2. Capture full peer metadata from `wg0.conf` and/or live `wg show dump`.
    let mut doc_opt = if state.config.config_path.exists() {
        match WgConfigDocument::load(&state.config.config_path) {
            Ok(d) => Some(d),
            Err(e) => return ApiResponse::error(500, "config_read_failed", e),
        }
    } else {
        None
    };

    let config_peer = doc_opt
        .as_ref()
        .and_then(|d| d.find_peer(&payload.public_key));
    let live_peer = state
        .backend
        .show_dump(&state.config.interface)
        .ok()
        .and_then(|d| {
            d.peers
                .into_iter()
                .find(|p| p.public_key == payload.public_key)
        });

    if config_peer.is_none() && live_peer.is_none() {
        return ApiResponse::error(404, "peer_not_found", "peer not found on interface or config");
    }

    let allowed_ips = config_peer
        .as_ref()
        .map(|p| p.allowed_ips.clone())
        .filter(|v| !v.is_empty())
        .or_else(|| live_peer.as_ref().map(|p| p.allowed_ips.clone()))
        .unwrap_or_default();

    let paused_record = PausedPeer {
        public_key: payload.public_key.clone(),
        preshared_key: config_peer.as_ref().and_then(|p| p.preshared_key.clone()),
        allowed_ips,
        persistent_keepalive: config_peer
            .as_ref()
            .and_then(|p| p.persistent_keepalive)
            .or_else(|| live_peer.as_ref().and_then(|p| p.persistent_keepalive)),
        endpoint: config_peer
            .as_ref()
            .and_then(|p| p.endpoint.clone())
            .or_else(|| live_peer.as_ref().and_then(|p| p.endpoint.clone())),
        comment: config_peer.as_ref().and_then(|p| p.comment.clone()),
        paused_at: unix_now(),
    };

    // 3. Persist paused metadata FIRST so peer definition is never lost on partial failure.
    paused_store.upsert(paused_record);
    if let Err(e) = paused_store.save_atomic(&state.paused_peers_path) {
        return ApiResponse::error(500, "paused_store_write_failed", e);
    }

    // 4. Remove from live WireGuard interface and `wg0.conf`.
    if let Err(e) = state
        .backend
        .remove_peer(&state.config.interface, &payload.public_key)
    {
        return ApiResponse::error(500, "wg_remove_failed", e.to_string());
    }
    if let Some(doc) = doc_opt.as_mut()
        && let Ok(true) = doc.remove_peer(&payload.public_key)
        && let Err(e) = doc.save_atomic(&state.config.config_path)
    {
        return ApiResponse::error(500, "config_write_failed", e);
    }

    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "action": "paused",
            "public_key": payload.public_key,
            "already_paused": false,
        }),
    )
}

fn handle_resume_peer(state: &ApiState, body: &[u8]) -> ApiResponse {
    let payload: PeerKeyRequest = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => return ApiResponse::error(400, "invalid_json", e.to_string()),
    };
    if let Err(e) = validate_wg_key("public_key", &payload.public_key) {
        return ApiResponse::error(400, "validation_failed", e.to_string());
    }

    let _guard = state.mutation_lock.lock().unwrap();

    // 1. Load paused record from `paused-peers.json`.
    let mut paused_store = match PausedPeerStore::load(&state.paused_peers_path) {
        Ok(s) => s,
        Err(e) => return ApiResponse::error(500, "paused_store_read_failed", e),
    };
    let Some(paused) = paused_store.get(&payload.public_key).cloned() else {
        return ApiResponse::error(404, "peer_not_paused", "peer is not in paused state");
    };

    // 2. Re-apply live via `wg set`.
    let wg_spec = WgPeerSet {
        public_key: paused.public_key.clone(),
        preshared_key: paused.preshared_key.clone(),
        allowed_ips: paused.allowed_ips.clone(),
        persistent_keepalive: paused.persistent_keepalive,
    };
    if let Err(e) = state.backend.set_peer(&state.config.interface, &wg_spec) {
        return ApiResponse::error(500, "wg_set_failed", e.to_string());
    }

    // 3. Restore `[Peer]` block surgically in `wg0.conf`.
    if state.config.config_path.exists() {
        let mut doc = match WgConfigDocument::load(&state.config.config_path) {
            Ok(d) => d,
            Err(e) => return ApiResponse::error(500, "config_read_failed", e),
        };
        let upsert = PeerUpsert {
            public_key: paused.public_key.clone(),
            preshared_key: paused.preshared_key.clone(),
            allowed_ips: paused.allowed_ips.clone(),
            persistent_keepalive: paused.persistent_keepalive,
            endpoint: paused.endpoint.clone(),
            comment: paused.comment.clone(),
        };
        if let Err(e) = doc.upsert_peer(&upsert) {
            return ApiResponse::error(400, "validation_failed", e);
        }
        if let Err(e) = doc.save_atomic(&state.config.config_path) {
            return ApiResponse::error(500, "config_write_failed", e);
        }
    }

    // 4. Remove from paused store now that live + config are restored.
    paused_store.remove(&payload.public_key);
    if let Err(e) = paused_store.save_atomic(&state.paused_peers_path) {
        return ApiResponse::error(500, "paused_store_write_failed", e);
    }

    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "action": "resumed",
            "public_key": paused.public_key,
            "allowed_ips": paused.allowed_ips,
        }),
    )
}

fn handle_sync_peers(state: &ApiState, body: &[u8]) -> ApiResponse {
    let payload: SyncPeersRequest = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => return ApiResponse::error(400, "invalid_json", e.to_string()),
    };

    // 1. Validate all desired peers upfront before any state mutation (atomic validation).
    let mut validated: Vec<PeerUpsert> = Vec::with_capacity(payload.peers.len());
    let mut seen_keys: HashSet<String> = HashSet::new();
    for peer in &payload.peers {
        let item = match validate_upsert_request(peer) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        if !seen_keys.insert(item.public_key.clone()) {
            return ApiResponse::error(
                400,
                "duplicate_peer",
                format!("duplicate public_key '{}' in sync payload", item.public_key),
            );
        }
        validated.push(item);
    }

    let _guard = state.mutation_lock.lock().unwrap();

    // 2. Snapshot current live peers and config document.
    let dump = match state.backend.show_dump(&state.config.interface) {
        Ok(d) => d,
        Err(e) => return ApiResponse::error(503, "interface_unavailable", e.to_string()),
    };
    let live_map: HashMap<String, WgPeerDump> = dump
        .peers
        .into_iter()
        .map(|p| (p.public_key.clone(), p))
        .collect();

    let mut doc_opt = if state.config.config_path.exists() {
        match WgConfigDocument::load(&state.config.config_path) {
            Ok(d) => Some(d),
            Err(e) => return ApiResponse::error(500, "config_read_failed", e),
        }
    } else {
        None
    };

    let mut added = 0usize;
    let mut updated = 0usize;
    let mut unchanged = 0usize;
    let mut removed = 0usize;
    let mut config_dirty = false;

    // 3. Reconcile desired peers idempotently.
    for desired in &validated {
        let matches_live = live_map.get(&desired.public_key).is_some_and(|live| {
            live.allowed_ips == desired.allowed_ips
                && (desired.persistent_keepalive.is_none()
                    || live.persistent_keepalive == desired.persistent_keepalive.filter(|&k| k > 0))
                && desired.preshared_key.is_none()
        });
        let matches_cfg = doc_opt.as_ref().is_none_or(|doc| {
            doc.find_peer(&desired.public_key).is_some_and(|cfg| {
                cfg.allowed_ips == desired.allowed_ips
                    && (desired.persistent_keepalive.is_none()
                        || cfg.persistent_keepalive
                            == desired.persistent_keepalive.filter(|&k| k > 0))
                    && (desired.preshared_key.is_none()
                        || cfg.preshared_key == desired.preshared_key)
                    && (desired.comment.is_none() || cfg.comment == desired.comment)
            })
        });

        if matches_live && matches_cfg {
            unchanged += 1;
            continue;
        }

        let wg_spec = WgPeerSet {
            public_key: desired.public_key.clone(),
            preshared_key: desired.preshared_key.clone(),
            allowed_ips: desired.allowed_ips.clone(),
            persistent_keepalive: desired.persistent_keepalive,
        };
        if let Err(e) = state.backend.set_peer(&state.config.interface, &wg_spec) {
            return ApiResponse::error(500, "wg_set_failed", e.to_string());
        }

        if let Some(doc) = doc_opt.as_mut() {
            if let Err(e) = doc.upsert_peer(desired) {
                return ApiResponse::error(400, "validation_failed", e);
            }
            config_dirty = true;
        }

        if live_map.contains_key(&desired.public_key) {
            updated += 1;
        } else {
            added += 1;
        }
    }

    // 4. Optional prune (disabled by default to protect adopted unmanaged peers).
    if payload.prune {
        for live_key in live_map.keys() {
            if !seen_keys.contains(live_key) {
                if let Err(e) = state
                    .backend
                    .remove_peer(&state.config.interface, live_key)
                {
                    return ApiResponse::error(500, "wg_remove_failed", e.to_string());
                }
                if let Some(doc) = doc_opt.as_mut()
                    && let Ok(true) = doc.remove_peer(live_key)
                {
                    config_dirty = true;
                }
                removed += 1;
            }
        }
    }

    // 5. Commit config changes atomically in a single write if anything changed.
    if config_dirty
        && let Some(doc) = doc_opt.as_ref()
        && let Err(e) = doc.save_atomic(&state.config.config_path)
    {
        return ApiResponse::error(500, "config_write_failed", e);
    }

    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "added": added,
            "updated": updated,
            "unchanged": unchanged,
            "removed": removed,
        }),
    )
}

fn validate_upsert_request(req: &UpsertPeerRequest) -> Result<PeerUpsert, ApiResponse> {
    if let Err(e) = validate_wg_key("public_key", &req.public_key) {
        return Err(ApiResponse::error(400, "validation_failed", e.to_string()));
    }
    if let Some(psk) = &req.preshared_key
        && let Err(e) = validate_wg_key("preshared_key", psk)
    {
        return Err(ApiResponse::error(400, "validation_failed", e.to_string()));
    }
    let nets = match validate_allowed_ips(&req.allowed_ips) {
        Ok(n) => n,
        Err(e) => return Err(ApiResponse::error(400, "validation_failed", e.to_string())),
    };
    let normalized_ips = nets.into_iter().map(|n| n.to_string()).collect();

    let keepalive = match req.persistent_keepalive {
        Some(v) => match validate_keepalive(v) {
            Ok(k) => Some(k),
            Err(e) => return Err(ApiResponse::error(400, "validation_failed", e.to_string())),
        },
        None => None,
    };

    let comment = match &req.comment {
        Some(c) if !c.trim().is_empty() => match validate_comment(c) {
            Ok(clean) => Some(clean),
            Err(e) => return Err(ApiResponse::error(400, "validation_failed", e.to_string())),
        },
        _ => None,
    };

    Ok(PeerUpsert {
        public_key: req.public_key.clone(),
        preshared_key: req.preshared_key.clone(),
        allowed_ips: normalized_ips,
        persistent_keepalive: keepalive,
        endpoint: None,
        comment,
    })
}

fn load_peer_comments(config_path: &std::path::Path) -> HashMap<String, String> {
    WgConfigDocument::load(config_path)
        .ok()
        .map(|doc| {
            doc.peers()
                .into_iter()
                .filter_map(|p| p.comment.map(|c| (p.public_key, c)))
                .collect()
        })
        .unwrap_or_default()
}

fn enrich_peers(peers: &[WgPeerDump], comments: &HashMap<String, String>) -> Vec<EnrichedPeer> {
    peers
        .iter()
        .map(|p| EnrichedPeer {
            public_key: p.public_key.clone(),
            has_preshared_key: p.has_preshared_key,
            endpoint: p.endpoint.clone(),
            allowed_ips: p.allowed_ips.clone(),
            latest_handshake: p.latest_handshake,
            rx_bytes: p.rx_bytes,
            tx_bytes: p.tx_bytes,
            persistent_keepalive: p.persistent_keepalive,
            online: p.online,
            comment: comments.get(&p.public_key).cloned(),
        })
        .collect()
}
