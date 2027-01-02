// Versioned HTTP/1.1 JSON Control API (`/v1/*`).
// Shared handler invoked identically by the Unix Socket listener (local trust via 0660 mode),
// Windows Named Pipe listener (local trust via DACL), and Remote HTTPS TLS listener (Bearer + CIDR).

use crate::auth::{extract_bearer_token, is_ip_allowed, verify_bearer_token};
use crate::config::Config;
use crate::config_file::{PeerUpsert, WgConfigDocument, WgConfigMetadata};
use crate::paused::{PausedPeer, PausedPeerPublic, PausedPeerStore};
use crate::routing::{
    CompiledPbr, DnsGraceCache, DnsResolver, NFT_TABLE_NAME, PbrBackend, RealDnsResolver,
    RealPbrBackend, RoutingRule, RoutingRuleStore, RoutingStatusSummary, compile_pbr_script,
    detect_nft_binary,
};
use crate::upstream::{
    DEFAULT_UPSTREAM_MTU, RealUpstreamBackend, UpstreamBackend, UpstreamConfig,
    UpstreamPublicStatus, UpstreamRuntimeStatus, UpstreamStore, default_interface_for_table,
    detect_ip_binary, fwmark_for_table,
};
use crate::validate::{
    validate_address_cidr, validate_allowed_ips, validate_cidr_list, validate_comment,
    validate_dns_servers, validate_endpoint, validate_keepalive, validate_mtu, validate_table_id,
    validate_upstream_interface, validate_upstream_slug, validate_wg_key,
};
use crate::wireguard::{WgBackend, WgPeerDump, WgPeerSet, read_ip_forward, unix_now};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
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

#[derive(Debug, Default)]
struct RoutingRuntimeState {
    grace_cache: DnsGraceCache,
    last_refresh_at: Option<u64>,
    resolved_v4_count: usize,
    resolved_v6_count: usize,
    last_applied_script: Option<String>,
}

pub struct ApiState {
    pub config: Config,
    pub backend: Arc<dyn WgBackend>,
    pub paused_peers_path: PathBuf,
    pub upstreams_path: PathBuf,
    pub routing_rules_path: PathBuf,
    pub upstream_backend: Arc<dyn UpstreamBackend>,
    pub pbr_backend: Arc<dyn PbrBackend>,
    pub dns_resolver: Arc<dyn DnsResolver>,
    pub allowed_cidrs: Vec<IpNet>,
    pub started_at: Instant,
    /// Serializes WireGuard live + `wg0.conf` + `paused-peers.json` mutations to avoid races.
    mutation_lock: Mutex<()>,
    /// Serializes upstream tunnel + PBR routing + background DNS refresh mutations.
    upstream_lock: Mutex<()>,
    routing_runtime: Mutex<RoutingRuntimeState>,
}

impl ApiState {
    pub fn new(
        config: Config,
        backend: Arc<dyn WgBackend>,
        paused_peers_path: PathBuf,
    ) -> Result<Self, String> {
        let state_dir = paused_peers_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let upstream_backend: Arc<dyn UpstreamBackend> = Arc::new(RealUpstreamBackend::new(
            config.resolve_wg_bin(),
            detect_ip_binary(),
            state_dir.clone(),
        ));
        let pbr_backend: Arc<dyn PbrBackend> = Arc::new(RealPbrBackend::new(detect_nft_binary()));
        let dns_resolver: Arc<dyn DnsResolver> = Arc::new(RealDnsResolver);
        Self::with_backends(
            config,
            backend,
            paused_peers_path,
            state_dir,
            upstream_backend,
            pbr_backend,
            dns_resolver,
        )
    }

    pub fn with_backends(
        config: Config,
        backend: Arc<dyn WgBackend>,
        paused_peers_path: PathBuf,
        state_dir: PathBuf,
        upstream_backend: Arc<dyn UpstreamBackend>,
        pbr_backend: Arc<dyn PbrBackend>,
        dns_resolver: Arc<dyn DnsResolver>,
    ) -> Result<Self, String> {
        let allowed_cidrs =
            validate_cidr_list(&config.remote.allowed_cidrs).map_err(|e| e.to_string())?;
        let upstreams_path = state_dir.join("upstreams.json");
        let routing_rules_path = state_dir.join("routing-rules.json");
        Ok(Self {
            config,
            backend,
            paused_peers_path,
            upstreams_path,
            routing_rules_path,
            upstream_backend,
            pbr_backend,
            dns_resolver,
            allowed_cidrs,
            started_at: Instant::now(),
            mutation_lock: Mutex::new(()),
            upstream_lock: Mutex::new(()),
            routing_runtime: Mutex::new(RoutingRuntimeState::default()),
        })
    }

    /// Background DNS refresh pass: re-resolves configured routing domains and reapplies
    /// `table inet walkabout_vpn_pbr` only if the compiled nftables script changed.
    pub fn refresh_pbr_if_changed(&self) -> Result<bool, String> {
        let _guard = self.upstream_lock.lock().unwrap_or_else(|e| e.into_inner());
        let upstreams = UpstreamStore::load(&self.upstreams_path)?;
        let rules = RoutingRuleStore::load(&self.routing_rules_path)?;
        if upstreams.upstreams.is_empty() && rules.rules.is_empty() {
            return Ok(false);
        }
        let (_, changed) = apply_pbr_locked(self, &upstreams.upstreams, &rules.rules, false)?;
        Ok(changed)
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

fn deserialize_null_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
struct UpsertUpstreamRequest {
    slug: String,
    #[serde(default)]
    interface: Option<String>,
    #[serde(default)]
    table_id: Option<u32>,
    private_key: String,
    address_cidr: String,
    peer_public_key: String,
    #[serde(default)]
    preshared_key: Option<String>,
    endpoint: String,
    #[serde(default, deserialize_with = "deserialize_null_vec")]
    dns_servers: Vec<String>,
    #[serde(default)]
    mtu: Option<u32>,
    #[serde(default)]
    persistent_keepalive: Option<u64>,
    #[serde(default)]
    kill_switch: Option<bool>,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct RemoveUpstreamRequest {
    slug: String,
}

#[derive(Debug, Deserialize)]
struct SyncRoutingRequest {
    rules: Vec<RoutingRule>,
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
        ("GET", "/v1/upstreams") => handle_list_upstreams(state),
        ("POST", "/v1/upstreams") => handle_upsert_upstream(state, &req.body),
        ("POST", "/v1/upstreams/remove") => handle_remove_upstream(state, &req.body),
        ("POST", "/v1/routing/sync") => handle_sync_routing(state, &req.body),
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

fn collect_upstream_statuses(
    state: &ApiState,
    upstreams: &[UpstreamConfig],
) -> HashMap<String, UpstreamRuntimeStatus> {
    upstreams
        .iter()
        .map(|u| (u.slug.clone(), state.upstream_backend.status(u)))
        .collect()
}

/// Compile and (conditionally or unconditionally) apply `table inet walkabout_vpn_pbr`.
/// Caller must hold `state.upstream_lock`.
fn apply_pbr_locked(
    state: &ApiState,
    upstreams: &[UpstreamConfig],
    rules: &[RoutingRule],
    force_apply: bool,
) -> Result<(CompiledPbr, bool), String> {
    let statuses = collect_upstream_statuses(state, upstreams);
    let now = unix_now();

    let compiled = {
        let mut rt = state
            .routing_runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        compile_pbr_script(
            &state.config.interface,
            &state.config.lan_pbr,
            upstreams,
            &statuses,
            rules,
            state.dns_resolver.as_ref(),
            &mut rt.grace_cache,
            now,
        )?
    };

    let should_apply = {
        let rt = state
            .routing_runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        force_apply || rt.last_applied_script.as_deref() != Some(compiled.script.as_str())
    };

    if should_apply {
        #[cfg(target_os = "linux")]
        if state.config.lan_pbr.enabled && !state.config.lan_pbr.interface.is_empty() {
            // Suppress ICMP redirects for router-on-a-stick LAN clients and ensure IPv4 forwarding.
            let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n");
            let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/send_redirects", b"0\n");
            let iface_sysctl = format!(
                "/proc/sys/net/ipv4/conf/{}/send_redirects",
                state.config.lan_pbr.interface
            );
            let _ = std::fs::write(&iface_sysctl, b"0\n");
        }
        state
            .pbr_backend
            .apply_nft_script(&compiled.script)
            .map_err(|e| e.to_string())?;
    }

    {
        let mut rt = state
            .routing_runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        rt.last_refresh_at = Some(now);
        rt.resolved_v4_count = compiled.resolved_v4_count;
        rt.resolved_v6_count = compiled.resolved_v6_count;
        if should_apply {
            rt.last_applied_script = Some(compiled.script.clone());
        }
    }

    Ok((compiled, should_apply))
}

fn handle_list_upstreams(state: &ApiState) -> ApiResponse {
    let _guard = state.upstream_lock.lock().unwrap_or_else(|e| e.into_inner());
    let store = match UpstreamStore::load(&state.upstreams_path) {
        Ok(s) => s,
        Err(e) => return ApiResponse::error(500, "upstream_store_read_failed", e),
    };
    let rule_store = match RoutingRuleStore::load(&state.routing_rules_path) {
        Ok(s) => s,
        Err(e) => return ApiResponse::error(500, "routing_store_read_failed", e),
    };

    let upstreams: Vec<UpstreamPublicStatus> = store
        .upstreams
        .iter()
        .map(|u| {
            let rt = state.upstream_backend.status(u);
            UpstreamPublicStatus::from_config_and_runtime(u, &rt)
        })
        .collect();

    let routing = {
        let rt = state
            .routing_runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        RoutingStatusSummary {
            rule_count: rule_store.rules.len(),
            resolved_v4_count: rt.resolved_v4_count,
            resolved_v6_count: rt.resolved_v6_count,
            last_refresh_at: rt.last_refresh_at,
            nft_table: NFT_TABLE_NAME.to_string(),
        }
    };

    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "upstreams": upstreams,
            "routing": routing,
        }),
    )
}

fn handle_upsert_upstream(state: &ApiState, body: &[u8]) -> ApiResponse {
    let payload: UpsertUpstreamRequest = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => return ApiResponse::error(400, "invalid_json", e.to_string()),
    };

    // 1. Fail-closed validation of all user-supplied fields before acquiring lock or mutating state.
    if let Err(e) = validate_upstream_slug(&payload.slug) {
        return ApiResponse::error(400, "validation_failed", e.to_string());
    }
    if let Err(e) = validate_wg_key("private_key", &payload.private_key) {
        return ApiResponse::error(400, "validation_failed", e.to_string());
    }
    if let Err(e) = validate_wg_key("peer_public_key", &payload.peer_public_key) {
        return ApiResponse::error(400, "validation_failed", e.to_string());
    }
    let preshared_key = match payload.preshared_key {
        Some(psk) if psk.is_empty() => None,
        Some(psk) => {
            if let Err(e) = validate_wg_key("preshared_key", &psk) {
                return ApiResponse::error(400, "validation_failed", e.to_string());
            }
            Some(psk)
        }
        None => None,
    };
    let normalized_cidr = match validate_address_cidr(&payload.address_cidr) {
        Ok(nets) => nets
            .into_iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(","),
        Err(e) => return ApiResponse::error(400, "validation_failed", e.to_string()),
    };
    let endpoint = match validate_endpoint(&payload.endpoint) {
        Ok(ep) => ep,
        Err(e) => return ApiResponse::error(400, "validation_failed", e.to_string()),
    };
    let dns_servers = match validate_dns_servers(&payload.dns_servers) {
        Ok(d) => d,
        Err(e) => return ApiResponse::error(400, "validation_failed", e.to_string()),
    };
    let mtu = match payload.mtu {
        Some(m) => match validate_mtu(m) {
            Ok(v) => v,
            Err(e) => return ApiResponse::error(400, "validation_failed", e.to_string()),
        },
        None => DEFAULT_UPSTREAM_MTU,
    };
    let persistent_keepalive = match payload.persistent_keepalive {
        Some(v) => match validate_keepalive(v) {
            Ok(0) => None,
            Ok(k) => Some(k),
            Err(e) => return ApiResponse::error(400, "validation_failed", e.to_string()),
        },
        None => None,
    };
    if let Some(tid) = payload.table_id
        && let Err(e) = validate_table_id(tid)
    {
        return ApiResponse::error(400, "validation_failed", e.to_string());
    }

    let _guard = state.upstream_lock.lock().unwrap_or_else(|e| e.into_inner());

    // 2. Load store, resolve defaults/existing allocation, and enforce isolation & uniqueness.
    let mut store = match UpstreamStore::load(&state.upstreams_path) {
        Ok(s) => s,
        Err(e) => return ApiResponse::error(500, "upstream_store_read_failed", e),
    };
    let previous = store.get(&payload.slug).cloned();

    let table_id = match payload.table_id {
        Some(tid) => tid,
        None => match &previous {
            Some(prev) => prev.table_id,
            None => match store.allocate_table_id(Some(&payload.slug)) {
                Ok(tid) => tid,
                Err(e) => return ApiResponse::error(409, "table_exhausted", e),
            },
        },
    };
    if let Some(conflict) = store.find_table_conflict(table_id, Some(&payload.slug)) {
        return ApiResponse::error(
            409,
            "table_id_conflict",
            format!(
                "table_id {} is already assigned to upstream '{}'",
                table_id, conflict
            ),
        );
    }

    let interface = match &payload.interface {
        Some(iface) if !iface.is_empty() => iface.clone(),
        _ => match &previous {
            Some(prev) if prev.table_id == table_id => prev.interface.clone(),
            _ => default_interface_for_table(table_id),
        },
    };
    if let Err(e) = validate_upstream_interface(&interface, &state.config.interface) {
        return ApiResponse::error(400, "validation_failed", e.to_string());
    }
    if let Some(conflict) = store.find_interface_conflict(&interface, Some(&payload.slug)) {
        return ApiResponse::error(
            409,
            "interface_conflict",
            format!(
                "interface '{}' is already assigned to upstream '{}'",
                interface, conflict
            ),
        );
    }

    let upstream = UpstreamConfig {
        slug: payload.slug.clone(),
        interface,
        table_id,
        fwmark: fwmark_for_table(table_id),
        private_key: payload.private_key,
        address_cidr: normalized_cidr,
        peer_public_key: payload.peer_public_key,
        preshared_key,
        endpoint,
        dns_servers,
        mtu,
        persistent_keepalive,
        kill_switch: payload.kill_switch.unwrap_or(true),
        enabled: payload.enabled.unwrap_or(true),
    };

    // 3. Persist state atomically (0600) in `<state_dir>/upstreams.json`.
    store.upsert(upstream.clone());
    if let Err(e) = store.save_atomic(&state.upstreams_path) {
        return ApiResponse::error(500, "upstream_store_write_failed", e);
    }

    // 4. If interface or table_id changed on update, tear down the old isolated resources first.
    if let Some(prev) = &previous
        && (prev.interface != upstream.interface || prev.table_id != upstream.table_id)
    {
        let _ = state
            .upstream_backend
            .tear_down(prev, &state.config.interface);
    }

    // 5. Bring up or tear down the isolated upstream tunnel according to `enabled`.
    let rules = RoutingRuleStore::load(&state.routing_rules_path)
        .map(|s| s.rules)
        .unwrap_or_default();

    if upstream.enabled {
        if let Err(e) = state
            .upstream_backend
            .bring_up(&upstream, &state.config.interface)
        {
            // Re-apply PBR so kill_switch engages fail-closed if bring_up failed.
            let _ = apply_pbr_locked(state, &store.upstreams, &rules, true);
            return ApiResponse::error(500, "upstream_bring_up_failed", e.to_string());
        }
    } else if let Err(e) = state
        .upstream_backend
        .tear_down(&upstream, &state.config.interface)
    {
        return ApiResponse::error(500, "upstream_tear_down_failed", e.to_string());
    }

    // 6. Re-apply PBR nftables table (`table inet walkabout_vpn_pbr`).
    if let Err(e) = apply_pbr_locked(state, &store.upstreams, &rules, true) {
        return ApiResponse::error(500, "pbr_apply_failed", e);
    }

    let rt = state.upstream_backend.status(&upstream);
    let public_status = UpstreamPublicStatus::from_config_and_runtime(&upstream, &rt);

    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "upstream": public_status,
        }),
    )
}

fn handle_remove_upstream(state: &ApiState, body: &[u8]) -> ApiResponse {
    let payload: RemoveUpstreamRequest = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => return ApiResponse::error(400, "invalid_json", e.to_string()),
    };
    if let Err(e) = validate_upstream_slug(&payload.slug) {
        return ApiResponse::error(400, "validation_failed", e.to_string());
    }

    let _guard = state.upstream_lock.lock().unwrap_or_else(|e| e.into_inner());

    let mut store = match UpstreamStore::load(&state.upstreams_path) {
        Ok(s) => s,
        Err(e) => return ApiResponse::error(500, "upstream_store_read_failed", e),
    };
    let Some(removed) = store.remove(&payload.slug) else {
        return ApiResponse::error(
            404,
            "upstream_not_found",
            format!("upstream '{}' not found", payload.slug),
        );
    };

    // Tear down link/route/rule first (never touches primary interface).
    if let Err(e) = state
        .upstream_backend
        .tear_down(&removed, &state.config.interface)
    {
        return ApiResponse::error(500, "upstream_tear_down_failed", e.to_string());
    }

    if let Err(e) = store.save_atomic(&state.upstreams_path) {
        return ApiResponse::error(500, "upstream_store_write_failed", e);
    }

    let rules = RoutingRuleStore::load(&state.routing_rules_path)
        .map(|s| s.rules)
        .unwrap_or_default();
    if let Err(e) = apply_pbr_locked(state, &store.upstreams, &rules, true) {
        return ApiResponse::error(500, "pbr_apply_failed", e);
    }

    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "removed": payload.slug,
        }),
    )
}

fn handle_sync_routing(state: &ApiState, body: &[u8]) -> ApiResponse {
    let payload: SyncRoutingRequest = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => return ApiResponse::error(400, "invalid_json", e.to_string()),
    };

    // 1. Validate every rule fail-closed before persisting or applying nftables.
    let mut normalized_rules: Vec<RoutingRule> = Vec::with_capacity(payload.rules.len());
    let mut seen_ids: HashSet<String> = HashSet::new();
    for rule in &payload.rules {
        let clean = match rule.validate_and_normalize() {
            Ok(r) => r,
            Err(e) => return ApiResponse::error(400, "validation_failed", e),
        };
        if !seen_ids.insert(clean.id.clone()) {
            return ApiResponse::error(
                400,
                "duplicate_rule",
                format!("duplicate routing rule id '{}'", clean.id),
            );
        }
        normalized_rules.push(clean);
    }

    let _guard = state.upstream_lock.lock().unwrap_or_else(|e| e.into_inner());

    // 2. Persist rules atomically (0600) in `<state_dir>/routing-rules.json`.
    let rule_store = RoutingRuleStore {
        rules: normalized_rules,
    };
    if let Err(e) = rule_store.save_atomic(&state.routing_rules_path) {
        return ApiResponse::error(500, "routing_store_write_failed", e);
    }

    // 3. Load upstreams, resolve domains with grace cache, compile & atomically apply nftables.
    let upstreams = match UpstreamStore::load(&state.upstreams_path) {
        Ok(s) => s.upstreams,
        Err(e) => return ApiResponse::error(500, "upstream_store_read_failed", e),
    };

    let (compiled, _) = match apply_pbr_locked(state, &upstreams, &rule_store.rules, true) {
        Ok(res) => res,
        Err(e) => return ApiResponse::error(500, "pbr_apply_failed", e),
    };

    ApiResponse::json(
        200,
        &json!({
            "ok": true,
            "applied_rules": compiled.applied_rules,
            "resolved_v4_count": compiled.resolved_v4_count,
            "resolved_v6_count": compiled.resolved_v6_count,
            "warnings": compiled.warnings,
        }),
    )
}
