// Strict fail-closed validators for WireGuard identifiers, keys, CIDRs, and API inputs.
// All external inputs must pass these checks before touching `wg` or `wg0.conf`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ipnet::IpNet;
use std::fmt;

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
}
