// Strict fail-closed validators for WireGuard identifiers, keys, CIDRs, and API inputs.
// All external inputs must pass these checks before touching `wg` or `wg0.conf`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ipnet::IpNet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub field: &'static str,
    pub message: String,
}

impl ValidationError {
    pub fn new(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {}: {}", self.field, self.message)
    }
}

impl std::error::Error for ValidationError {}

/// Validate Linux/Windows WireGuard interface name: `^[a-zA-Z0-9_=+.-]{1,15}$`.
pub fn validate_interface_name(name: &str) -> Result<(), ValidationError> {
    if name.is_empty() || name.len() > 15 {
        return Err(ValidationError::new(
            "interface",
            "must be between 1 and 15 characters",
        ));
    }
    if name == "." || name == ".." {
        return Err(ValidationError::new(
            "interface",
            "must not be '.' or '..'",
        ));
    }
    let valid = name.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'=' | b'+' | b'.' | b'-')
    });
    if !valid {
        return Err(ValidationError::new(
            "interface",
            "contains disallowed characters (allowed: A-Z, a-z, 0-9, _, =, +, ., -)",
        ));
    }
    Ok(())
}

/// Validate a WireGuard Curve25519 key (public key or preshared key).
/// Must be exact 44-char canonical standard base64 decoding to 32 non-zero bytes, with zero whitespace.
pub fn validate_wg_key(field: &'static str, key: &str) -> Result<[u8; 32], ValidationError> {
    if key.len() != 44 {
        return Err(ValidationError::new(
            field,
            "must be exactly 44 characters of standard base64",
        ));
    }
    if !key.is_ascii()
        || key
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ValidationError::new(
            field,
            "must not contain whitespace or control characters",
        ));
    }
    if !key.ends_with('=') {
        return Err(ValidationError::new(
            field,
            "must be canonical 44-char padded base64",
        ));
    }
    let decoded = STANDARD
        .decode(key.as_bytes())
        .map_err(|_| ValidationError::new(field, "invalid standard base64 encoding"))?;
    if decoded.len() != 32 {
        return Err(ValidationError::new(
            field,
            "must decode to exactly 32 bytes",
        ));
    }
    // Reject non-canonical trailing bits by verifying re-encoding matches byte-for-byte.
    if STANDARD.encode(&decoded) != key {
        return Err(ValidationError::new(
            field,
            "non-canonical base64 encoding",
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    if out.iter().all(|&b| b == 0) {
        return Err(ValidationError::new(field, "all-zero key is not allowed"));
    }
    Ok(out)
}

/// Validate a non-empty list of IPv4/IPv6 CIDR strings for WireGuard `AllowedIPs`.
pub fn validate_allowed_ips(ips: &[String]) -> Result<Vec<IpNet>, ValidationError> {
    if ips.is_empty() {
        return Err(ValidationError::new(
            "allowed_ips",
            "must contain at least one CIDR entry",
        ));
    }
    if ips.len() > 256 {
        return Err(ValidationError::new(
            "allowed_ips",
            "too many CIDR entries (max 256)",
        ));
    }
    let mut parsed = Vec::with_capacity(ips.len());
    for raw in ips {
        if raw.is_empty()
            || raw
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b',')
        {
            return Err(ValidationError::new(
                "allowed_ips",
                format!("invalid CIDR entry '{}'", raw),
            ));
        }
        let net: IpNet = raw.parse().map_err(|_| {
            ValidationError::new("allowed_ips", format!("invalid CIDR '{}'", raw))
        })?;
        parsed.push(net);
    }
    Ok(parsed)
}

/// Validate a list of optional remote listener allowlist CIDRs (may be empty).
pub fn validate_cidr_list(cidrs: &[String]) -> Result<Vec<IpNet>, ValidationError> {
    let mut parsed = Vec::with_capacity(cidrs.len());
    for raw in cidrs {
        if raw.is_empty()
            || raw
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(ValidationError::new(
                "allowed_cidrs",
                format!("invalid CIDR entry '{}'", raw),
            ));
        }
        let net: IpNet = raw.parse().map_err(|_| {
            ValidationError::new("allowed_cidrs", format!("invalid CIDR '{}'", raw))
        })?;
        parsed.push(net);
    }
    Ok(parsed)
}

/// Validate persistent keepalive value in seconds (`0..=65535`).
pub fn validate_keepalive(value: u64) -> Result<u16, ValidationError> {
    u16::try_from(value).map_err(|_| {
        ValidationError::new("persistent_keepalive", "must be in range 0..=65535")
    })
}

/// Validate optional peer comment to prevent newline/section injection in `wg0.conf`.
pub fn validate_comment(comment: &str) -> Result<String, ValidationError> {
    let trimmed = comment.trim();
    if trimmed.len() > 256 {
        return Err(ValidationError::new(
            "comment",
            "must be 256 bytes or fewer",
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b == b'\n' || b == b'\r' || b == b'\0' || b.is_ascii_control())
    {
        return Err(ValidationError::new(
            "comment",
            "must not contain newlines or control characters",
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate a 64-character hex SHA-256 digest string.
pub fn validate_sha256_hex(field: &'static str, value: &str) -> Result<[u8; 32], ValidationError> {
    if value.len() != 64 {
        return Err(ValidationError::new(
            field,
            "must be a 64-character hex SHA-256 digest",
        ));
    }
    let bytes = hex::decode(value)
        .map_err(|_| ValidationError::new(field, "must be valid hexadecimal"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Validate upstream tunnel slug: `^[a-z0-9][a-z0-9_-]{0,47}$`.
pub fn validate_upstream_slug(slug: &str) -> Result<(), ValidationError> {
    if slug.is_empty() || slug.len() > 48 {
        return Err(ValidationError::new(
            "slug",
            "must be between 1 and 48 characters",
        ));
    }
    let bytes = slug.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(ValidationError::new(
            "slug",
            "must start with a lowercase letter or digit",
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(ValidationError::new(
            "slug",
            "may only contain lowercase letters, digits, '_', and '-'",
        ));
    }
    Ok(())
}

/// Validate an isolated upstream interface name: `^[a-zA-Z0-9_-]{1,15}$` and strictly
/// distinct from the adopted primary interface (`config.interface`).
pub fn validate_upstream_interface(
    name: &str,
    primary_interface: &str,
) -> Result<(), ValidationError> {
    if name.is_empty() || name.len() > 15 {
        return Err(ValidationError::new(
            "interface",
            "must be between 1 and 15 characters",
        ));
    }
    let valid = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if !valid {
        return Err(ValidationError::new(
            "interface",
            "must match ^[a-zA-Z0-9_-]{1,15}$",
        ));
    }
    if name == primary_interface {
        return Err(ValidationError::new(
            "interface",
            format!(
                "must not equal the primary interface '{}'",
                primary_interface
            ),
        ));
    }
    Ok(())
}

/// Validate an isolated policy routing table ID (`200..=250`).
pub fn validate_table_id(table_id: u32) -> Result<u32, ValidationError> {
    if !(200..=250).contains(&table_id) {
        return Err(ValidationError::new(
            "table_id",
            "must be in isolated routing table range 200..=250",
        ));
    }
    Ok(table_id)
}

/// Validate an upstream address CIDR field (supports single CIDR or comma-separated IPv4/IPv6 CIDRs).
pub fn validate_address_cidr(raw: &str) -> Result<Vec<IpNet>, ValidationError> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b == b'\n' || b == b'\r' || b == b'\0' || b.is_ascii_control())
    {
        return Err(ValidationError::new(
            "address_cidr",
            "must be a valid CIDR without control characters",
        ));
    }
    let mut nets = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty()
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(ValidationError::new(
                "address_cidr",
                format!("invalid CIDR entry '{}'", part),
            ));
        }
        let net: IpNet = trimmed.parse().map_err(|_| {
            ValidationError::new("address_cidr", format!("invalid CIDR '{}'", trimmed))
        })?;
        nets.push(net);
    }
    if nets.is_empty() || nets.len() > 16 {
        return Err(ValidationError::new(
            "address_cidr",
            "must contain between 1 and 16 CIDR entries",
        ));
    }
    Ok(nets)
}

/// Validate a WireGuard peer endpoint (`host:port`, `ipv4:port`, or `[ipv6]:port`).
pub fn validate_endpoint(endpoint: &str) -> Result<String, ValidationError> {
    if endpoint.is_empty() || endpoint.len() > 260 {
        return Err(ValidationError::new(
            "endpoint",
            "must be a non-empty host:port",
        ));
    }
    if !endpoint.is_ascii()
        || endpoint
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ValidationError::new(
            "endpoint",
            "must not contain whitespace or control characters",
        ));
    }

    // 1. Direct IPv4:port or [IPv6]:port parsing.
    if let Ok(sock) = endpoint.parse::<SocketAddr>() {
        if sock.port() == 0 {
            return Err(ValidationError::new(
                "endpoint",
                "port must be between 1 and 65535",
            ));
        }
        return Ok(endpoint.to_string());
    }

    // 2. Hostname:port parsing.
    let Some((host, port_str)) = endpoint.rsplit_once(':') else {
        return Err(ValidationError::new(
            "endpoint",
            "must be formatted as host:port",
        ));
    };
    if host.is_empty() || host.contains(':') || host.contains('[') || host.contains(']') {
        return Err(ValidationError::new(
            "endpoint",
            "invalid endpoint host format",
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| ValidationError::new("endpoint", "invalid endpoint port"))?;
    if port == 0 {
        return Err(ValidationError::new(
            "endpoint",
            "port must be between 1 and 65535",
        ));
    }
    validate_hostname_syntax("endpoint", host)?;
    Ok(endpoint.to_string())
}

/// Validate optional DNS server IP list for an upstream tunnel.
pub fn validate_dns_servers(servers: &[String]) -> Result<Vec<String>, ValidationError> {
    if servers.len() > 16 {
        return Err(ValidationError::new(
            "dns_servers",
            "too many DNS servers (max 16)",
        ));
    }
    let mut normalized = Vec::with_capacity(servers.len());
    for raw in servers {
        if raw.is_empty()
            || raw
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(ValidationError::new(
                "dns_servers",
                format!("invalid DNS IP '{}'", raw),
            ));
        }
        let ip: IpAddr = raw
            .parse()
            .map_err(|_| ValidationError::new("dns_servers", format!("invalid IP '{}'", raw)))?;
        normalized.push(ip.to_string());
    }
    Ok(normalized)
}

/// Validate WireGuard interface MTU (`576..=9000`).
pub fn validate_mtu(mtu: u32) -> Result<u16, ValidationError> {
    if !(576..=9000).contains(&mtu) {
        return Err(ValidationError::new(
            "mtu",
            "must be in range 576..=9000",
        ));
    }
    Ok(mtu as u16)
}

/// Validate a DNS domain name for policy-based routing (normalized lowercase, no trailing dot).
pub fn validate_domain(domain: &str) -> Result<String, ValidationError> {
    if domain.is_empty()
        || !domain.is_ascii()
        || domain
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ValidationError::new(
            "domains",
            format!("invalid domain '{}'", domain),
        ));
    }
    let stripped = domain.strip_suffix('.').unwrap_or(domain);
    validate_hostname_syntax("domains", stripped)?;
    Ok(stripped.to_ascii_lowercase())
}

/// Validate a routing rule ID (`^[a-zA-Z0-9_-]{1,64}$`).
pub fn validate_rule_id(id: &str) -> Result<(), ValidationError> {
    if id.is_empty() || id.len() > 64 {
        return Err(ValidationError::new(
            "id",
            "must be between 1 and 64 characters",
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ValidationError::new(
            "id",
            "must match ^[a-zA-Z0-9_-]{1,64}$",
        ));
    }
    Ok(())
}

/// Validate a routing rule scope identifier (`^[a-zA-Z0-9_-]{1,32}$`).
pub fn validate_scope(scope: &str) -> Result<(), ValidationError> {
    if scope.is_empty() || scope.len() > 32 {
        return Err(ValidationError::new(
            "scope",
            "must be between 1 and 32 characters",
        ));
    }
    if !scope
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ValidationError::new(
            "scope",
            "must match ^[a-zA-Z0-9_-]{1,32}$",
        ));
    }
    Ok(())
}

/// Validate a list of IP addresses or CIDRs (accepts bare `IpAddr` normalized to `/32` or `/128`).
pub fn validate_ip_or_cidr_list(
    field: &'static str,
    entries: &[String],
    max_entries: usize,
) -> Result<Vec<IpNet>, ValidationError> {
    if entries.len() > max_entries {
        return Err(ValidationError::new(
            field,
            format!("too many entries (max {})", max_entries),
        ));
    }
    let mut out = Vec::with_capacity(entries.len());
    for raw in entries {
        if raw.is_empty()
            || raw
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b',')
        {
            return Err(ValidationError::new(
                field,
                format!("invalid IP/CIDR entry '{}'", raw),
            ));
        }
        if let Ok(net) = raw.parse::<IpNet>() {
            out.push(net.trunc());
        } else if let Ok(ip) = raw.parse::<IpAddr>() {
            out.push(IpNet::from(ip));
        } else {
            return Err(ValidationError::new(
                field,
                format!("invalid IP/CIDR '{}'", raw),
            ));
        }
    }
    Ok(out)
}

fn validate_hostname_syntax(field: &'static str, host: &str) -> Result<(), ValidationError> {
    if host.is_empty() || host.len() > 253 {
        return Err(ValidationError::new(
            field,
            format!("hostname '{}' length must be 1..=253", host),
        ));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ValidationError::new(
                field,
                format!("invalid hostname label in '{}'", host),
            ));
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(ValidationError::new(
                field,
                format!("hostname label must not start or end with '-' in '{}'", host),
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(ValidationError::new(
                field,
                format!("invalid character in hostname '{}'", host),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    #[test]
    fn interface_name_validation_accepts_valid_and_rejects_injection() {
        assert!(validate_interface_name("wg0").is_ok());
        assert!(validate_interface_name("wg_prod-01.a+b=").is_ok());
        assert!(validate_interface_name("").is_err());
        assert!(validate_interface_name("thisinterfaceistoolong").is_err());
        assert!(validate_interface_name("wg0;rm -rf /").is_err());
        assert!(validate_interface_name("wg0\n").is_err());
        assert!(validate_interface_name("../wg0").is_err());
        assert!(validate_interface_name("..").is_err());
        assert!(validate_interface_name("wg 0").is_err());
    }

    #[test]
    fn wg_key_validation_strict() {
        assert!(validate_wg_key("public_key", &sample_key(7)).is_ok());
        // All-zero key rejected
        assert!(validate_wg_key("public_key", &sample_key(0)).is_err());
        // Trailing newline or whitespace rejected
        assert!(validate_wg_key("public_key", &format!("{}\n", sample_key(7))).is_err());
        assert!(validate_wg_key("public_key", &format!(" {}", &sample_key(7)[..43])).is_err());
        // Wrong length rejected
        assert!(validate_wg_key("public_key", "not-a-valid-key").is_err());
        // Non-canonical trailing bits in 43rd char rejected
        let mut bad = sample_key(7);
        bad.replace_range(42..43, "B");
        assert!(validate_wg_key("public_key", &bad).is_err());
    }

    #[test]
    fn allowed_ips_validation_rejects_injection() {
        assert!(validate_allowed_ips(&["10.8.0.2/32".into(), "fd00::2/128".into()]).is_ok());
        assert!(validate_allowed_ips(&[]).is_err());
        assert!(validate_allowed_ips(&["10.8.0.2".into()]).is_err());
        assert!(validate_allowed_ips(&["10.8.0.2/32\n[Peer]".into()]).is_err());
        assert!(validate_allowed_ips(&["10.8.0.2/32,10.8.0.3/32".into()]).is_err());
        assert!(validate_allowed_ips(&["10.8.0.2/33".into()]).is_err());
    }

    #[test]
    fn comment_validation_rejects_newlines() {
        assert_eq!(
            validate_comment("Alice laptop").unwrap(),
            "Alice laptop"
        );
        assert!(validate_comment("Alice\n[Peer]\nPublicKey = foo").is_err());
        assert!(validate_comment("Alice\r\nBob").is_err());
        assert!(validate_comment(&"a".repeat(257)).is_err());
    }

    #[test]
    fn keepalive_bounds() {
        assert_eq!(validate_keepalive(0).unwrap(), 0);
        assert_eq!(validate_keepalive(25).unwrap(), 25);
        assert_eq!(validate_keepalive(65535).unwrap(), 65535);
        assert!(validate_keepalive(65536).is_err());
    }

    #[test]
    fn upstream_validators_fail_closed() {
        assert!(validate_upstream_slug("pia-uk-london").is_ok());
        assert!(validate_upstream_slug("mullvad_se1").is_ok());
        assert!(validate_upstream_slug("").is_err());
        assert!(validate_upstream_slug("-leading-dash").is_err());
        assert!(validate_upstream_slug("UpperCase").is_err());
        assert!(validate_upstream_slug("bad;slug").is_err());
        assert!(validate_upstream_slug(&"a".repeat(49)).is_err());

        assert!(validate_upstream_interface("wgu201", "wg0").is_ok());
        assert!(validate_upstream_interface("wg0", "wg0").is_err());
        assert!(validate_upstream_interface("wgu.201", "wg0").is_err());
        assert!(validate_upstream_interface("wgu201;sh", "wg0").is_err());
        assert!(validate_upstream_interface(&"a".repeat(16), "wg0").is_err());

        assert!(validate_table_id(200).is_ok());
        assert!(validate_table_id(250).is_ok());
        assert!(validate_table_id(199).is_err());
        assert!(validate_table_id(251).is_err());

        assert_eq!(validate_address_cidr("10.0.0.2/32").unwrap().len(), 1);
        assert_eq!(
            validate_address_cidr("10.0.0.2/32, fd00::2/128")
                .unwrap()
                .len(),
            2
        );
        assert!(validate_address_cidr("10.0.0.2").is_err());
        assert!(validate_address_cidr("10.0.0.2/32\nrm -rf /").is_err());

        assert!(validate_endpoint("198.51.100.10:1337").is_ok());
        assert!(validate_endpoint("[2001:db8::1]:51820").is_ok());
        assert!(validate_endpoint("uk-london.privacy.network:1337").is_ok());
        assert!(validate_endpoint("uk-london.privacy.network:0").is_err());
        assert!(validate_endpoint("uk-london.privacy.network").is_err());
        assert!(validate_endpoint("bad host:51820").is_err());
        assert!(validate_endpoint("bad;host:51820").is_err());

        assert!(validate_dns_servers(&["10.0.0.243".into(), "2606:4700:4700::1111".into()]).is_ok());
        assert!(validate_dns_servers(&["not-an-ip".into()]).is_err());

        assert_eq!(validate_mtu(1420).unwrap(), 1420);
        assert!(validate_mtu(500).is_err());
        assert!(validate_mtu(9001).is_err());

        assert_eq!(validate_domain("Netflix.COM.").unwrap(), "netflix.com");
        assert!(validate_domain("bad;domain.com").is_err());
        assert!(validate_domain("-bad.com").is_err());
        assert!(validate_domain("bad..com").is_err());

        assert!(validate_rule_id("rule_1-a").is_ok());
        assert!(validate_rule_id("bad rule").is_err());
        assert!(validate_scope("global").is_ok());
        assert!(validate_scope("user").is_ok());
        assert!(validate_scope("bad;scope").is_err());
    }
}
