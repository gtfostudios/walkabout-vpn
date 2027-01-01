// Bearer token generation/constant-time verification, CIDR allowlist matching, and ECDSA P-256 TLS cert generation.

use crate::validate::validate_sha256_hex;
use ipnet::IpNet;
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone)]
pub struct GeneratedTlsCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CertValidity {
    pub valid: bool,
    pub expired: bool,
    pub not_yet_valid: bool,
    pub subject: String,
    pub fingerprint_sha256: String,
    pub days_remaining: i64,
}

/// Generate a 32-byte CSPRNG bearer token and its lowercase hex SHA-256 digest.
/// The daemon stores only `token_sha256` and never logs or persists the plaintext token.
pub fn generate_bearer_token() -> Result<(String, String), String> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| format!("failed to read OS CSPRNG: {}", e))?;
    let plaintext = format!("wvpn_{}", hex::encode(raw));
    let digest = sha256_hex(plaintext.as_bytes());
    Ok((plaintext, digest))
}

/// Compute lowercase hex SHA-256 digest of bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Verify a presented bearer token against a hex SHA-256 hash in constant time.
/// Fails closed if the expected hash is missing or malformed.
pub fn verify_bearer_token(presented: &str, expected_sha256_hex: &str) -> bool {
    let Ok(expected_bytes) = validate_sha256_hex("token_sha256", expected_sha256_hex) else {
        return false;
    };
    if presented.is_empty() {
        return false;
    }
    let presented_digest = Sha256::digest(presented.as_bytes());
    let mut actual_bytes = [0u8; 32];
    actual_bytes.copy_from_slice(&presented_digest);
    bool::from(actual_bytes.ct_eq(&expected_bytes))
}

/// Extract bearer token from an HTTP `Authorization` header value.
pub fn extract_bearer_token(auth_header: &str) -> Option<&str> {
    let (scheme, token) = auth_header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    if token.is_empty()
        || token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    Some(token)
}

/// Check whether `peer_ip` matches the optional remote CIDR allowlist.
/// Empty allowlist permits all IPs. Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`).
pub fn is_ip_allowed(peer_ip: IpAddr, allowed_cidrs: &[IpNet]) -> bool {
    if allowed_cidrs.is_empty() {
        return true;
    }
    let normalized = match peer_ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    allowed_cidrs.iter().any(|net| net.contains(&normalized))
}

/// Generate a self-signed ECDSA P-256 X.509 certificate and private key for the remote HTTPS listener.
pub fn generate_self_signed_tls_cert(extra_sans: &[String]) -> Result<GeneratedTlsCert, String> {
    let mut sans: Vec<String> = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    for san in extra_sans {
        let trimmed = san.trim();
        if !trimmed.is_empty() && !sans.iter().any(|s| s == trimmed) {
            sans.push(trimmed.to_string());
        }
    }

    let mut params = CertificateParams::new(sans)
        .map_err(|e| format!("failed to build TLS certificate params: {}", e))?;
    params
        .distinguished_name
        .push(DnType::CommonName, "walkabout-vpn");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Walkabout VPN");

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("failed to generate ECDSA P-256 keypair: {}", e))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("failed to self-sign TLS certificate: {}", e))?;

    let der_bytes = cert.der().as_ref();
    let fingerprint_sha256 = sha256_hex(der_bytes);

    Ok(GeneratedTlsCert {
        cert_pem: cert.pem(),
        key_pem: key_pair.serialize_pem(),
        fingerprint_sha256,
    })
}

/// Compute lowercase hex SHA-256 fingerprint of the first PEM certificate.
pub fn cert_fingerprint_from_pem(cert_pem: &str) -> Result<String, String> {
    let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes())
        .map_err(|e| format!("failed to parse PEM certificate: {}", e))?;
    Ok(sha256_hex(cert.as_ref()))
}

/// Inspect PEM certificate validity (expiry, subject, SHA-256 fingerprint) for `doctor`.
pub fn inspect_tls_cert_pem(cert_pem: &str) -> Result<CertValidity, String> {
    let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
        .map_err(|e| format!("failed to parse PEM certificate: {}", e))?;
    let fingerprint_sha256 = sha256_hex(cert_der.as_ref());

    let (_, parsed) = x509_parser::parse_x509_certificate(cert_der.as_ref())
        .map_err(|e| format!("failed to parse X.509 DER certificate: {}", e))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let not_before = parsed.validity().not_before.timestamp();
    let not_after = parsed.validity().not_after.timestamp();
    let expired = now > not_after;
    let not_yet_valid = now < not_before;
    let days_remaining = (not_after - now) / 86_400;

    Ok(CertValidity {
        valid: !expired && !not_yet_valid,
        expired,
        not_yet_valid,
        subject: parsed.subject().to_string(),
        fingerprint_sha256,
        days_remaining,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn bearer_token_generation_and_constant_time_verify() {
        let (token, hash) = generate_bearer_token().unwrap();
        assert!(token.starts_with("wvpn_"));
        assert_eq!(hash.len(), 64);
        assert!(verify_bearer_token(&token, &hash));
        assert!(!verify_bearer_token(&format!("{}x", token), &hash));
        assert!(!verify_bearer_token("", &hash));
        assert!(!verify_bearer_token(&token, ""));
        assert!(!verify_bearer_token(&token, "invalid"));
    }

    #[test]
    fn extract_bearer_header_strict() {
        assert_eq!(extract_bearer_token("Bearer abc123"), Some("abc123"));
        assert_eq!(extract_bearer_token("bearer abc123"), Some("abc123"));
        assert_eq!(extract_bearer_token("Basic abc123"), None);
        assert_eq!(extract_bearer_token("Bearer "), None);
        assert_eq!(extract_bearer_token("Bearer abc def"), None);
    }

    #[test]
    fn cidr_allowlist_handles_ipv4_ipv6_and_mapped() {
        let cidrs: Vec<IpNet> = vec![
            "10.0.0.0/8".parse().unwrap(),
            "127.0.0.1/32".parse().unwrap(),
            "fd00::/8".parse().unwrap(),
        ];
        assert!(is_ip_allowed(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 5)), &cidrs));
        assert!(is_ip_allowed(IpAddr::V4(Ipv4Addr::LOCALHOST), &cidrs));
        assert!(!is_ip_allowed(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), &cidrs));
        assert!(is_ip_allowed(
            IpAddr::V6("fd12::1".parse::<Ipv6Addr>().unwrap()),
            &cidrs
        ));
        assert!(!is_ip_allowed(
            IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
            &cidrs
        ));
        // IPv4-mapped IPv6 address should match IPv4 CIDR
        let mapped = IpAddr::V6(Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped());
        assert!(is_ip_allowed(mapped, &cidrs));
        // Empty allowlist permits any IP
        assert!(is_ip_allowed(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), &[]));
    }

    #[test]
    fn self_signed_ecdsa_cert_generates_and_validates() {
        let generated = generate_self_signed_tls_cert(&["10.0.0.1".to_string()]).unwrap();
        assert!(generated.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(generated.key_pem.contains("BEGIN PRIVATE KEY"));
        assert_eq!(generated.fingerprint_sha256.len(), 64);

        let fp = cert_fingerprint_from_pem(&generated.cert_pem).unwrap();
        assert_eq!(fp, generated.fingerprint_sha256);

        let status = inspect_tls_cert_pem(&generated.cert_pem).unwrap();
        assert!(status.valid);
        assert!(!status.expired);
        assert_eq!(status.fingerprint_sha256, generated.fingerprint_sha256);
    }
}
