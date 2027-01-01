// Surgical parser and atomic editor for WireGuard `wg0.conf` files.
// CRITICAL INVARIANT: Preserves every `[Interface]` line (including `PrivateKey`, `PostUp`,
// `PostDown`, `PreUp`, `PreDown`, comments, blank lines) and every unrelated `[Peer]` block
// byte-for-byte while atomically (temp + chmod 0600 + rename) updating a target peer.

use crate::config::write_file_atomic_0600;
use crate::validate::{validate_allowed_ips, validate_comment, validate_keepalive, validate_wg_key};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct WgConfigMetadata {
    pub addresses: Vec<String>,
    pub listen_port: Option<u16>,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub has_post_up: bool,
    pub has_post_down: bool,
    pub save_config: Option<bool>,
    pub configured_peer_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigPeerRecord {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
    pub endpoint: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PeerUpsert {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
    pub endpoint: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone)]
enum Section {
    Preamble(Vec<String>),
    Interface(Vec<String>),
    Peer {
        leading_comments: Vec<String>,
        lines: Vec<String>,
    },
    Other(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct WgConfigDocument {
    sections: Vec<Section>,
    line_ending: &'static str,
    trailing_newline: bool,
}

impl WgConfigDocument {
    /// Parse a `wg0.conf` file losslessly from disk (strictly read-only).
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read WireGuard config '{}': {}", path.display(), e))?;
        Ok(Self::parse(&raw))
    }

    /// Parse raw `wg0.conf` text into ordered lossless sections.
    pub fn parse(raw: &str) -> Self {
        let line_ending = if raw.contains("\r\n") { "\r\n" } else { "\n" };
        let trailing_newline = raw.ends_with('\n');
        let lines: Vec<String> = raw
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
            .collect();
        // If input ended with a newline, split('\n') produces one extra trailing empty element.
        let lines = if trailing_newline && lines.last().is_some_and(String::is_empty) {
            lines[..lines.len() - 1].to_vec()
        } else {
            lines
        };

        let mut sections: Vec<Section> = Vec::new();
        let mut current: Option<Section> = None;

        for line in lines {
            let trimmed = line.trim();
            if is_section_header(trimmed) {
                // Flush previous section and peel attached peer header comments if applicable.
                let mut attached_comments: Vec<String> = Vec::new();
                if trimmed.eq_ignore_ascii_case("[Peer]")
                    && let Some(prev) = current.as_mut()
                {
                    attached_comments = peel_attached_peer_comments(prev);
                }
                if let Some(prev) = current.take() {
                    sections.push(prev);
                }

                if trimmed.eq_ignore_ascii_case("[Interface]") {
                    current = Some(Section::Interface(vec![line]));
                } else if trimmed.eq_ignore_ascii_case("[Peer]") {
                    current = Some(Section::Peer {
                        leading_comments: attached_comments,
                        lines: vec![line],
                    });
                } else {
                    current = Some(Section::Other(vec![line]));
                }
            } else {
                match current.as_mut() {
                    Some(Section::Preamble(v))
                    | Some(Section::Interface(v))
                    | Some(Section::Other(v))
                    | Some(Section::Peer { lines: v, .. }) => v.push(line),
                    None => {
                        current = Some(Section::Preamble(vec![line]));
                    }
                }
            }
        }

        if let Some(last) = current {
            sections.push(last);
        }

        Self {
            sections,
            line_ending,
            trailing_newline,
        }
    }

    /// Render the document back to string preserving untouched sections byte-for-byte.
    pub fn render(&self) -> String {
        let mut out_lines: Vec<&str> = Vec::new();
        for section in &self.sections {
            match section {
                Section::Preamble(v) | Section::Interface(v) | Section::Other(v) => {
                    for l in v {
                        out_lines.push(l.as_str());
                    }
                }
                Section::Peer {
                    leading_comments,
                    lines,
                } => {
                    for l in leading_comments {
                        out_lines.push(l.as_str());
                    }
                    for l in lines {
                        out_lines.push(l.as_str());
                    }
                }
            }
        }

        let mut rendered = out_lines.join(self.line_ending);
        if self.trailing_newline && !rendered.is_empty() {
            rendered.push_str(self.line_ending);
        }
        rendered
    }

    /// Extract read-only `[Interface]` metadata (NEVER exposes `PrivateKey`).
    pub fn metadata(&self) -> WgConfigMetadata {
        let mut meta = WgConfigMetadata::default();
        for section in &self.sections {
            match section {
                Section::Interface(lines) => {
                    for line in lines.iter().skip(1) {
                        if let Some((key, val)) = parse_kv_line(line) {
                            if key.eq_ignore_ascii_case("Address") {
                                for addr in val.split(',').map(str::trim).filter(|s| !s.is_empty())
                                {
                                    meta.addresses.push(addr.to_string());
                                }
                            } else if key.eq_ignore_ascii_case("ListenPort") {
                                meta.listen_port = val.parse::<u16>().ok();
                            } else if key.eq_ignore_ascii_case("DNS") {
                                for dns in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                                    meta.dns.push(dns.to_string());
                                }
                            } else if key.eq_ignore_ascii_case("MTU") {
                                meta.mtu = val.parse::<u16>().ok();
                            } else if key.eq_ignore_ascii_case("PostUp") {
                                meta.has_post_up = true;
                            } else if key.eq_ignore_ascii_case("PostDown") {
                                meta.has_post_down = true;
                            } else if key.eq_ignore_ascii_case("SaveConfig") {
                                meta.save_config = Some(val.eq_ignore_ascii_case("true"));
                            }
                        }
                    }
                }
                Section::Peer { .. } => {
                    meta.configured_peer_count += 1;
                }
                _ => {}
            }
        }
        meta
    }

    /// List all `[Peer]` blocks parsed from the config file.
    pub fn peers(&self) -> Vec<ConfigPeerRecord> {
        let mut out = Vec::new();
        for section in &self.sections {
            if let Section::Peer {
                leading_comments,
                lines,
            } = section
                && let Some(record) = parse_peer_block(leading_comments, lines)
            {
                out.push(record);
            }
        }
        out
    }

    /// Find a specific peer record by exact `PublicKey`.
    pub fn find_peer(&self, public_key: &str) -> Option<ConfigPeerRecord> {
        self.peers()
            .into_iter()
            .find(|p| p.public_key == public_key)
    }

    /// Surgically add a new `[Peer]` or update an existing `[Peer]` matched by `PublicKey`.
    /// Leaves `[Interface]` and all unrelated `[Peer]` blocks completely untouched.
    pub fn upsert_peer(&mut self, upsert: &PeerUpsert) -> Result<bool, String> {
        validate_wg_key("public_key", &upsert.public_key).map_err(|e| e.to_string())?;
        if let Some(psk) = &upsert.preshared_key {
            validate_wg_key("preshared_key", psk).map_err(|e| e.to_string())?;
        }
        let nets = validate_allowed_ips(&upsert.allowed_ips).map_err(|e| e.to_string())?;
        let allowed_csv = nets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        if let Some(ka) = upsert.persistent_keepalive {
            validate_keepalive(u64::from(ka)).map_err(|e| e.to_string())?;
        }
        let clean_comment = match &upsert.comment {
            Some(c) if !c.trim().is_empty() => Some(validate_comment(c).map_err(|e| e.to_string())?),
            _ => None,
        };

        // 1. Try in-place update of existing matching `[Peer]` block.
        for section in &mut self.sections {
            if let Section::Peer {
                leading_comments,
                lines,
            } = section
                && peer_block_public_key(lines).as_deref() == Some(upsert.public_key.as_str())
            {
                if let Some(comment) = clean_comment {
                    *leading_comments = vec![format!("# {}", comment)];
                }
                set_or_insert_kv(lines, "AllowedIPs", &allowed_csv);
                if let Some(psk) = &upsert.preshared_key {
                    set_or_insert_kv_after(lines, "PublicKey", "PresharedKey", psk);
                }
                if let Some(ka) = upsert.persistent_keepalive {
                    if ka == 0 {
                        remove_kv(lines, "PersistentKeepalive");
                    } else {
                        set_or_insert_kv(lines, "PersistentKeepalive", &ka.to_string());
                    }
                }
                if let Some(ep) = &upsert.endpoint
                    && !ep.trim().is_empty()
                {
                    set_or_insert_kv(lines, "Endpoint", ep.trim());
                }
                return Ok(false); // updated existing
            }
        }

        // 2. Append new `[Peer]` block with clean blank-line separation from previous section.
        ensure_trailing_blank_line(&mut self.sections);

        let leading_comments = clean_comment
            .map(|c| vec![format!("# {}", c)])
            .unwrap_or_default();
        let mut new_lines = vec![
            "[Peer]".to_string(),
            format!("PublicKey = {}", upsert.public_key),
        ];
        if let Some(psk) = &upsert.preshared_key {
            new_lines.push(format!("PresharedKey = {}", psk));
        }
        new_lines.push(format!("AllowedIPs = {}", allowed_csv));
        if let Some(ep) = &upsert.endpoint
            && !ep.trim().is_empty()
        {
            new_lines.push(format!("Endpoint = {}", ep.trim()));
        }
        if let Some(ka) = upsert.persistent_keepalive
            && ka > 0
        {
            new_lines.push(format!("PersistentKeepalive = {}", ka));
        }

        self.sections.push(Section::Peer {
            leading_comments,
            lines: new_lines,
        });
        self.trailing_newline = true;
        Ok(true) // added new
    }

    /// Surgically remove the `[Peer]` block matching `public_key`.
    /// Returns `true` if a block was removed.
    pub fn remove_peer(&mut self, public_key: &str) -> Result<bool, String> {
        validate_wg_key("public_key", public_key).map_err(|e| e.to_string())?;
        let idx = self.sections.iter().position(|s| match s {
            Section::Peer { lines, .. } => peer_block_public_key(lines).as_deref() == Some(public_key),
            _ => false,
        });

        let Some(pos) = idx else {
            return Ok(false);
        };
        self.sections.remove(pos);

        // If we removed the last section, trim excess trailing blank lines on the new last section
        // only if removing left consecutive blank lines at EOF.
        if pos == self.sections.len()
            && let Some(last) = self.sections.last_mut()
        {
            trim_trailing_blank_lines(last);
        }
        Ok(true)
    }

    /// Atomically write the rendered config back to disk (`temp + chmod 0600 + rename`).
    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        let rendered = self.render();
        write_file_atomic_0600(path, rendered.as_bytes())
    }
}

fn is_section_header(trimmed: &str) -> bool {
    trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 3
}

fn parse_kv_line(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
        return None;
    }
    let (k, v) = trimmed.split_once('=')?;
    Some((k.trim(), v.trim()))
}

fn peer_block_public_key(lines: &[String]) -> Option<String> {
    for line in lines.iter().skip(1) {
        if let Some((k, v)) = parse_kv_line(line)
            && k.eq_ignore_ascii_case("PublicKey")
        {
            return Some(v.to_string());
        }
    }
    None
}

fn parse_peer_block(leading_comments: &[String], lines: &[String]) -> Option<ConfigPeerRecord> {
    let mut public_key: Option<String> = None;
    let mut preshared_key: Option<String> = None;
    let mut allowed_ips: Vec<String> = Vec::new();
    let mut persistent_keepalive: Option<u16> = None;
    let mut endpoint: Option<String> = None;

    for line in lines.iter().skip(1) {
        if let Some((k, v)) = parse_kv_line(line) {
            if k.eq_ignore_ascii_case("PublicKey") {
                public_key = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("PresharedKey") {
                preshared_key = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("AllowedIPs") {
                for cidr in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    allowed_ips.push(cidr.to_string());
                }
            } else if k.eq_ignore_ascii_case("PersistentKeepalive") {
                persistent_keepalive = v.parse::<u16>().ok().filter(|&n| n > 0);
            } else if k.eq_ignore_ascii_case("Endpoint") {
                endpoint = Some(v.to_string());
            }
        }
    }

    let comment = leading_comments
        .iter()
        .filter_map(|l| l.trim().strip_prefix('#').map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let comment = if comment.is_empty() {
        None
    } else {
        Some(comment)
    };

    Some(ConfigPeerRecord {
        public_key: public_key?,
        preshared_key,
        allowed_ips,
        persistent_keepalive,
        endpoint,
        comment,
    })
}

/// Peel contiguous `#` comment lines immediately preceding `[Peer]` only when separated from
/// previous key/value lines by a blank line (or start of preamble). This guarantees `[Interface]`
/// trailing comments without a blank line are never detached.
fn peel_attached_peer_comments(prev: &mut Section) -> Vec<String> {
    let lines = match prev {
        Section::Preamble(v)
        | Section::Interface(v)
        | Section::Other(v)
        | Section::Peer { lines: v, .. } => v,
    };

    let mut idx = lines.len();
    while idx > 0 && lines[idx - 1].trim().starts_with('#') {
        idx -= 1;
    }
    if idx == lines.len() {
        return Vec::new();
    }

    let preceded_by_blank_or_start = idx == 0 || lines[idx - 1].trim().is_empty();
    if preceded_by_blank_or_start {
        lines.split_off(idx)
    } else {
        Vec::new()
    }
}

fn set_or_insert_kv(lines: &mut Vec<String>, key: &str, value: &str) {
    let formatted = format!("{} = {}", key, value);
    for line in lines.iter_mut().skip(1) {
        if let Some((k, _)) = parse_kv_line(line)
            && k.eq_ignore_ascii_case(key)
        {
            *line = formatted;
            return;
        }
    }
    // Insert before any trailing blank lines in this peer block.
    let mut insert_at = lines.len();
    while insert_at > 1 && lines[insert_at - 1].trim().is_empty() {
        insert_at -= 1;
    }
    lines.insert(insert_at, formatted);
}

fn set_or_insert_kv_after(lines: &mut Vec<String>, anchor_key: &str, key: &str, value: &str) {
    let formatted = format!("{} = {}", key, value);
    for line in lines.iter_mut().skip(1) {
        if let Some((k, _)) = parse_kv_line(line)
            && k.eq_ignore_ascii_case(key)
        {
            *line = formatted;
            return;
        }
    }
    if let Some(pos) = lines.iter().enumerate().skip(1).find_map(|(i, l)| {
        parse_kv_line(l)
            .filter(|(k, _)| k.eq_ignore_ascii_case(anchor_key))
            .map(|_| i)
    }) {
        lines.insert(pos + 1, formatted);
    } else {
        set_or_insert_kv(lines, key, value);
    }
}

fn remove_kv(lines: &mut Vec<String>, key: &str) {
    lines.retain(|l| {
        parse_kv_line(l)
            .map(|(k, _)| !k.eq_ignore_ascii_case(key))
            .unwrap_or(true)
    });
}

fn ensure_trailing_blank_line(sections: &mut [Section]) {
    let Some(last) = sections.last_mut() else {
        return;
    };
    let lines = match last {
        Section::Preamble(v)
        | Section::Interface(v)
        | Section::Other(v)
        | Section::Peer { lines: v, .. } => v,
    };
    if lines.last().is_some_and(|l| !l.trim().is_empty()) {
        lines.push(String::new());
    }
}

fn trim_trailing_blank_lines(section: &mut Section) {
    let lines = match section {
        Section::Preamble(v)
        | Section::Interface(v)
        | Section::Other(v)
        | Section::Peer { lines: v, .. } => v,
    };
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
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

    fn realistic_wg_conf() -> (String, String, String, String) {
        let p1 = key(11);
        let p2 = key(22);
        let p3 = key(33);
        let psk1 = key(99);
        let content = format!(
            "# Production gateway config - do not overwrite\n\
             [Interface]\n\
             PrivateKey = {srv_priv}\n\
             Address = 10.50.0.1/24, fd42:10::1/64\n\
             ListenPort = 51820\n\
             MTU = 1420\n\
             PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE\n\
             PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE\n\
             # Custom comment directly inside Interface\n\
             \n\
             # Laptop Alice\n\
             [Peer]\n\
             PublicKey = {p1}\n\
             PresharedKey = {psk1}\n\
             AllowedIPs = 10.50.0.2/32, fd42:10::2/128\n\
             PersistentKeepalive = 25\n\
             \n\
             # Phone Bob\n\
             [Peer]\n\
             PublicKey = {p2}\n\
             AllowedIPs = 10.50.0.3/32\n\
             Endpoint = 203.0.113.5:51820\n\
             \n\
             [Peer]\n\
             PublicKey = {p3}\n\
             AllowedIPs = 10.50.0.4/32\n",
            srv_priv = key(1),
            p1 = p1,
            psk1 = psk1,
            p2 = p2,
            p3 = p3,
        );
        (content, p1, p2, p3)
    }

    #[test]
    fn lossless_roundtrip_is_byte_for_byte_identical() {
        let (raw, _, _, _) = realistic_wg_conf();
        let doc = WgConfigDocument::parse(&raw);
        assert_eq!(doc.render(), raw);

        let meta = doc.metadata();
        assert_eq!(meta.addresses, vec!["10.50.0.1/24", "fd42:10::1/64"]);
        assert_eq!(meta.listen_port, Some(51820));
        assert_eq!(meta.mtu, Some(1420));
        assert!(meta.has_post_up);
        assert!(meta.has_post_down);
        assert_eq!(meta.configured_peer_count, 3);
    }

    #[test]
    fn surgical_add_update_remove_preserves_interface_and_other_peers() {
        let (raw, p1, p2, p3) = realistic_wg_conf();
        let p4 = key(44);
        let psk4 = key(88);

        let mut doc = WgConfigDocument::parse(&raw);

        // 1. Add peer 4
        let added = doc
            .upsert_peer(&PeerUpsert {
                public_key: p4.clone(),
                preshared_key: Some(psk4.clone()),
                allowed_ips: vec!["10.50.0.5/32".into()],
                persistent_keepalive: Some(30),
                endpoint: None,
                comment: Some("Tablet Carol".into()),
            })
            .unwrap();
        assert!(added);
        let rendered_after_add = doc.render();
        assert!(rendered_after_add.contains("PostUp = iptables -A FORWARD"));
        assert!(rendered_after_add.contains("PostDown = iptables -D FORWARD"));
        assert!(rendered_after_add.contains("# Custom comment directly inside Interface"));
        assert!(rendered_after_add.contains("# Laptop Alice"));
        assert!(rendered_after_add.contains("# Phone Bob"));
        assert!(rendered_after_add.contains("# Tablet Carol"));
        assert!(rendered_after_add.contains(&format!("PresharedKey = {}", psk4)));

        // 2. Update peer 2 in-place (preserving its Endpoint!)
        let added_again = doc
            .upsert_peer(&PeerUpsert {
                public_key: p2.clone(),
                preshared_key: None,
                allowed_ips: vec!["10.50.0.30/32".into()],
                persistent_keepalive: Some(20),
                endpoint: None,
                comment: None,
            })
            .unwrap();
        assert!(!added_again);
        let peer2 = doc.find_peer(&p2).unwrap();
        assert_eq!(peer2.allowed_ips, vec!["10.50.0.30/32"]);
        assert_eq!(peer2.endpoint.as_deref(), Some("203.0.113.5:51820"));
        assert_eq!(peer2.persistent_keepalive, Some(20));
        assert_eq!(peer2.comment.as_deref(), Some("Phone Bob"));

        // 3. Remove peer 4 and verify peer 1, peer 2, peer 3, and [Interface] remain intact
        assert!(doc.remove_peer(&p4).unwrap());
        assert!(!doc.remove_peer(&p4).unwrap());
        let final_render = doc.render();
        assert!(!final_render.contains(&p4));
        assert!(!final_render.contains("Tablet Carol"));
        assert!(final_render.contains(&p1));
        assert!(final_render.contains(&p2));
        assert!(final_render.contains(&p3));
        assert!(final_render.contains("PostUp = iptables -A FORWARD"));
        assert!(final_render.contains("# Custom comment directly inside Interface"));
    }

    #[test]
    fn surgical_save_atomic_enforces_0600() {
        let (raw, _, _, _) = realistic_wg_conf();
        let dir = std::env::temp_dir().join(format!("walkabout-vpn-wgconf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("wg0.conf");

        let doc = WgConfigDocument::parse(&raw);
        doc.save_atomic(&path).unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), raw);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
