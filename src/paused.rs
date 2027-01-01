// Atomic 0600 JSON state store for paused WireGuard peers (`paused-peers.json`).
// Stores full peer metadata (including optional preshared key) so `resume` restores exact config.

use crate::config::write_file_atomic_0600;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PausedPeer {
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    pub allowed_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    pub paused_at: u64,
}

/// Public API view of a paused peer (never exposes `preshared_key`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PausedPeerPublic {
    pub public_key: String,
    pub has_preshared_key: bool,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
    pub endpoint: Option<String>,
    pub comment: Option<String>,
    pub paused_at: u64,
}

impl From<&PausedPeer> for PausedPeerPublic {
    fn from(p: &PausedPeer) -> Self {
        Self {
            public_key: p.public_key.clone(),
            has_preshared_key: p.preshared_key.is_some(),
            allowed_ips: p.allowed_ips.clone(),
            persistent_keepalive: p.persistent_keepalive,
            endpoint: p.endpoint.clone(),
            comment: p.comment.clone(),
            paused_at: p.paused_at,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PausedPeerStore {
    pub peers: Vec<PausedPeer>,
}

impl PausedPeerStore {
    /// Load paused peers from disk; missing file returns an empty store.
    pub fn load(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read paused peer store '{}': {}", path.display(), e))?;
        if raw.trim().is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse paused peer store '{}': {}", path.display(), e))
    }

    /// Persist atomically with 0600 permissions (protects stored preshared keys).
    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("failed to serialize paused peers: {}", e))?;
        write_file_atomic_0600(path, &json)
    }

    pub fn get(&self, public_key: &str) -> Option<&PausedPeer> {
        self.peers.iter().find(|p| p.public_key == public_key)
    }

    pub fn upsert(&mut self, peer: PausedPeer) {
        if let Some(existing) = self.peers.iter_mut().find(|p| p.public_key == peer.public_key) {
            *existing = peer;
        } else {
            self.peers.push(peer);
        }
    }

    pub fn remove(&mut self, public_key: &str) -> Option<PausedPeer> {
        let idx = self.peers.iter().position(|p| p.public_key == public_key)?;
        Some(self.peers.remove(idx))
    }

    pub fn public_views(&self) -> Vec<PausedPeerPublic> {
        self.peers.iter().map(PausedPeerPublic::from).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    #[test]
    fn paused_store_roundtrip_and_public_view_hides_psk() {
        let dir = std::env::temp_dir().join(format!("walkabout-vpn-paused-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("paused-peers.json");

        let pk = STANDARD.encode([5u8; 32]);
        let psk = STANDARD.encode([9u8; 32]);

        let mut store = PausedPeerStore::load(&path).unwrap();
        assert!(store.peers.is_empty());

        store.upsert(PausedPeer {
            public_key: pk.clone(),
            preshared_key: Some(psk.clone()),
            allowed_ips: vec!["10.0.0.5/32".into()],
            persistent_keepalive: Some(25),
            endpoint: None,
            comment: Some("Guest".into()),
            paused_at: 1_700_000_000,
        });
        store.save_atomic(&path).unwrap();

        let reloaded = PausedPeerStore::load(&path).unwrap();
        assert_eq!(reloaded.peers.len(), 1);
        assert_eq!(reloaded.get(&pk).unwrap().preshared_key.as_deref(), Some(psk.as_str()));

        let public_json = serde_json::to_string(&reloaded.public_views()).unwrap();
        assert!(!public_json.contains(&psk));
        assert!(public_json.contains("\"has_preshared_key\":true"));

        let _ = fs::remove_dir_all(&dir);
    }
}
