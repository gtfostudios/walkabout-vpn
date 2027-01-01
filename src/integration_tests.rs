// End-to-end integration tests over real local Unix sockets and real local HTTPS TLS loopback listeners.

use crate::api::{ApiRequest, ApiState, RequestContext, TransportKind, handle_request};
use crate::auth::{generate_bearer_token, generate_self_signed_tls_cert, sha256_hex};
use crate::config::{Config, RemoteConfig, write_file_atomic_0600, write_file_atomic_mode};
use crate::routing::{MockDnsResolver, MockPbrBackend};
use crate::server::{load_tls_server_config, spawn_dns_refresh_task, spawn_https_listener};
use crate::upstream::{MockUpstreamBackend, UpstreamRuntimeStatus};
use crate::wireguard::{MockWgBackend, WgBackend, WgPeerDump, unix_now};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

fn test_key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

struct TestEnv {
    dir: PathBuf,
    wg_conf: PathBuf,
    paused_path: PathBuf,
    backend: Arc<MockWgBackend>,
    upstream_backend: Arc<MockUpstreamBackend>,
    pbr_backend: Arc<MockPbrBackend>,
    dns_resolver: Arc<MockDnsResolver>,
    state: Arc<ApiState>,
    token: String,
    tls_cert_path: PathBuf,
    tls_key_path: PathBuf,
    tls_fingerprint: String,
    peer1_key: String,
    peer2_key: String,
}

impl TestEnv {
    fn new(name: &str, allowed_cidrs: Vec<String>) -> Self {
        let mut rand_bytes = [0u8; 6];
        getrandom::fill(&mut rand_bytes).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "walkabout-vpn-it-{}-{}",
            name,
            hex::encode(rand_bytes)
        ));
        fs::create_dir_all(&dir).unwrap();

        let srv_priv = test_key(1);
        let srv_pub = test_key(2);
        let peer1 = test_key(10);
        let peer1_psk = test_key(11);
        let peer2 = test_key(20);

        let wg_conf = dir.join("wg0.conf");
        let initial_conf = format!(
            "# Existing production WireGuard config\n\
             [Interface]\n\
             PrivateKey = {srv_priv}\n\
             Address = 10.99.0.1/24\n\
             ListenPort = 51820\n\
             PostUp = iptables -A FORWARD -i %i -j ACCEPT\n\
             PostDown = iptables -D FORWARD -i %i -j ACCEPT\n\
             \n\
             # Peer One\n\
             [Peer]\n\
             PublicKey = {peer1}\n\
             PresharedKey = {peer1_psk}\n\
             AllowedIPs = 10.99.0.2/32\n\
             PersistentKeepalive = 25\n\
             \n\
             # Peer Two\n\
             [Peer]\n\
             PublicKey = {peer2}\n\
             AllowedIPs = 10.99.0.3/32\n",
            srv_priv = srv_priv,
            peer1 = peer1,
            peer1_psk = peer1_psk,
            peer2 = peer2,
        );
        fs::write(&wg_conf, initial_conf).unwrap();

        let backend = Arc::new(MockWgBackend::new());
        let now = unix_now();
        backend.seed_interface(
            "wg0",
            &srv_pub,
            51820,
            vec![
                WgPeerDump {
                    public_key: peer1.clone(),
                    has_preshared_key: true,
                    endpoint: Some("198.51.100.1:51820".into()),
                    allowed_ips: vec!["10.99.0.2/32".into()],
                    latest_handshake: now.saturating_sub(30),
                    rx_bytes: 4096,
                    tx_bytes: 8192,
                    persistent_keepalive: Some(25),
                    online: true,
                },
                WgPeerDump {
                    public_key: peer2.clone(),
                    has_preshared_key: false,
                    endpoint: None,
                    allowed_ips: vec!["10.99.0.3/32".into()],
                    latest_handshake: 0,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    persistent_keepalive: None,
                    online: false,
                },
            ],
        );

        let (token, token_sha256) = generate_bearer_token().unwrap();
        let generated = generate_self_signed_tls_cert(&["127.0.0.1".into()]).unwrap();
        let tls_cert_path = dir.join("tls-cert.pem");
        let tls_key_path = dir.join("tls-key.pem");
        write_file_atomic_mode(&tls_cert_path, generated.cert_pem.as_bytes(), 0o644).unwrap();
        write_file_atomic_0600(&tls_key_path, generated.key_pem.as_bytes()).unwrap();

        let config = Config {
            interface: "wg0".into(),
            config_path: wg_conf.clone(),
            adopt_existing: true,
            unix_socket: dir.join("control.sock").display().to_string(),
            remote: RemoteConfig {
                enabled: true,
                listen: "127.0.0.1:0".into(),
                tls_cert: Some(tls_cert_path.clone()),
                tls_key: Some(tls_key_path.clone()),
                token_sha256: Some(token_sha256),
                allowed_cidrs,
            },
            ..Config::default()
        };

        let paused_path = dir.join("paused-peers.json");
        let upstream_backend = Arc::new(MockUpstreamBackend::new());
        let pbr_backend = Arc::new(MockPbrBackend::new());
        let dns_resolver = Arc::new(MockDnsResolver::new());
        let state = Arc::new(
            ApiState::with_backends(
                config,
                backend.clone(),
                paused_path.clone(),
                dir.clone(),
                upstream_backend.clone(),
                pbr_backend.clone(),
                dns_resolver.clone(),
            )
            .unwrap(),
        );

        Self {
            dir,
            wg_conf,
            paused_path,
            backend,
            upstream_backend,
            pbr_backend,
            dns_resolver,
            state,
            token,
            tls_cert_path,
            tls_key_path,
            tls_fingerprint: generated.fingerprint_sha256,
            peer1_key: peer1,
            peer2_key: peer2,
        }
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Fingerprint-pinning TLS verifier for loopback HTTPS integration tests (mirrors Walkabout pinning).
#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: String,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = sha256_hex(end_entity.as_ref());
        if actual == self.expected_sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("TLS fingerprint mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}

async fn send_https_request(
    addr: std::net::SocketAddr,
    fingerprint: &str,
    method: Method,
    path: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier {
            expected_sha256: fingerprint.to_string(),
        }))
        .with_no_client_auth();

    let tcp = TcpStream::connect(addr).await.unwrap();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let server_name = ServerName::try_from("localhost").unwrap();
    let tls_stream = connector.connect(server_name, tcp).await.unwrap();

    let io = TokioIo::new(tls_stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let payload = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("Host", "localhost")
        .header("Content-Type", "application/json");
    if let Some(tok) = bearer {
        builder = builder.header("Authorization", format!("Bearer {}", tok));
    }
    let req = builder.body(Full::new(Bytes::from(payload))).unwrap();

    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap();
    (status, parsed)
}

#[cfg(unix)]
async fn send_unix_request(
    socket_path: &std::path::Path,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let stream = tokio::net::UnixStream::connect(socket_path).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let payload = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("Host", "localhost")
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(payload)))
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap();
    (status, parsed)
}

#[test]
fn adopt_is_strictly_read_only_and_never_modifies_wg_conf() {
    let env = TestEnv::new("adopt-ro", vec![]);
    let before_hash = sha256_hex(&fs::read(&env.wg_conf).unwrap());

    let resp = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/adopt".into(),
            authorization: None,
            body: Vec::new(),
        },
        RequestContext {
            transport: TransportKind::UnixSocket,
            peer_ip: None,
        },
    );
    assert_eq!(resp.status, 200);
    let json: Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["adopted"], true);
    assert_eq!(json["running"], true);
    assert_eq!(json["listen_port"], 51820);
    assert_eq!(json["address_cidr"], "10.99.0.1/24");
    assert_eq!(json["config_metadata"]["has_post_up"], true);
    assert_eq!(json["config_metadata"]["has_post_down"], true);
    assert_eq!(json["peers"].as_array().unwrap().len(), 2);

    // Private key must NEVER appear in adoption response.
    let resp_text = String::from_utf8(resp.body).unwrap();
    assert!(!resp_text.contains(&test_key(1)));

    // wg0.conf SHA-256 must be 100% unchanged and zero mutating wg calls issued.
    let after_hash = sha256_hex(&fs::read(&env.wg_conf).unwrap());
    assert_eq!(before_hash, after_hash);
    assert!(env.backend.recorded_calls().is_empty());
}

#[test]
fn api_rejects_injection_keys_and_invalid_cidrs_without_touching_state() {
    let env = TestEnv::new("reject-inject", vec![]);
    let before_hash = sha256_hex(&fs::read(&env.wg_conf).unwrap());

    let bad_payloads = vec![
        json!({
            "public_key": "not-a-valid-key;rm -rf /",
            "allowed_ips": ["10.99.0.50/32"]
        }),
        json!({
            "public_key": test_key(50),
            "allowed_ips": ["10.99.0.50/32\nPostUp = evil"]
        }),
        json!({
            "public_key": test_key(50),
            "allowed_ips": ["10.99.0.50/32"],
            "comment": "safe\n[Peer]\nPublicKey = injected"
        }),
        json!({
            "public_key": test_key(50),
            "allowed_ips": ["10.99.0.50/32"],
            "persistent_keepalive": 70000
        }),
    ];

    for payload in bad_payloads {
        let resp = handle_request(
            &env.state,
            ApiRequest {
                method: "POST".into(),
                path: "/v1/peers".into(),
                authorization: None,
                body: serde_json::to_vec(&payload).unwrap(),
            },
            RequestContext {
                transport: TransportKind::UnixSocket,
                peer_ip: None,
            },
        );
        assert_eq!(resp.status, 400);
    }

    assert_eq!(sha256_hex(&fs::read(&env.wg_conf).unwrap()), before_hash);
    assert!(env.backend.recorded_calls().is_empty());
}

#[test]
fn remote_auth_enforces_cidr_and_constant_time_bearer_token() {
    let env = TestEnv::new("remote-auth", vec!["127.0.0.1/32".into()]);

    // 1. Disallowed IP -> 403
    let r1 = handle_request(
        &env.state,
        ApiRequest {
            method: "GET".into(),
            path: "/v1/health".into(),
            authorization: Some(format!("Bearer {}", env.token)),
            body: Vec::new(),
        },
        RequestContext {
            transport: TransportKind::RemoteHttps,
            peer_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))),
        },
    );
    assert_eq!(r1.status, 403);

    // 2. Allowed IP but missing token -> 401
    let r2 = handle_request(
        &env.state,
        ApiRequest {
            method: "GET".into(),
            path: "/v1/health".into(),
            authorization: None,
            body: Vec::new(),
        },
        RequestContext {
            transport: TransportKind::RemoteHttps,
            peer_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        },
    );
    assert_eq!(r2.status, 401);

    // 3. Allowed IP + wrong token -> 401
    let r3 = handle_request(
        &env.state,
        ApiRequest {
            method: "GET".into(),
            path: "/v1/health".into(),
            authorization: Some("Bearer wrong-token".into()),
            body: Vec::new(),
        },
        RequestContext {
            transport: TransportKind::RemoteHttps,
            peer_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        },
    );
    assert_eq!(r3.status, 401);

    // 4. Allowed IP + valid token -> 200
    let r4 = handle_request(
        &env.state,
        ApiRequest {
            method: "GET".into(),
            path: "/v1/health".into(),
            authorization: Some(format!("Bearer {}", env.token)),
            body: Vec::new(),
        },
        RequestContext {
            transport: TransportKind::RemoteHttps,
            peer_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        },
    );
    assert_eq!(r4.status, 200);
}

#[test]
fn pause_resume_remove_and_sync_lifecycle() {
    let env = TestEnv::new("lifecycle", vec![]);
    let local_ctx = || RequestContext {
        transport: TransportKind::UnixSocket,
        peer_ip: None,
    };

    // 1. Pause Peer 1 (which has a PSK and comment)
    let pause_resp = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers/pause".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({ "public_key": env.peer1_key })).unwrap(),
        },
        local_ctx(),
    );
    assert_eq!(pause_resp.status, 200);
    assert!(env.paused_path.exists());
    // Live backend should only have Peer 2 now
    let live_after_pause = env.backend.show_dump("wg0").unwrap();
    assert_eq!(live_after_pause.peers.len(), 1);
    assert_eq!(live_after_pause.peers[0].public_key, env.peer2_key);
    // wg0.conf still preserves PostUp/PostDown and Peer 2, but not Peer 1
    let conf_paused = fs::read_to_string(&env.wg_conf).unwrap();
    assert!(conf_paused.contains("PostUp = iptables -A FORWARD -i %i -j ACCEPT"));
    assert!(!conf_paused.contains(&env.peer1_key));
    assert!(conf_paused.contains(&env.peer2_key));

    // 2. Resume Peer 1 -> restores exact public key, PSK, allowed_ips, keepalive, comment!
    let resume_resp = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers/resume".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({ "public_key": env.peer1_key })).unwrap(),
        },
        local_ctx(),
    );
    assert_eq!(resume_resp.status, 200);
    let live_after_resume = env.backend.show_dump("wg0").unwrap();
    assert_eq!(live_after_resume.peers.len(), 2);
    let restored = live_after_resume
        .peers
        .iter()
        .find(|p| p.public_key == env.peer1_key)
        .unwrap();
    assert!(restored.has_preshared_key);
    assert_eq!(restored.allowed_ips, vec!["10.99.0.2/32"]);
    assert_eq!(restored.persistent_keepalive, Some(25));
    let conf_resumed = fs::read_to_string(&env.wg_conf).unwrap();
    assert!(conf_resumed.contains(&test_key(11))); // original PSK preserved
    assert!(conf_resumed.contains("# Peer One"));

    // 3. Idempotent sync: adding peer 3 while leaving peers 1 and 2 intact
    let peer3 = test_key(30);
    let sync_body = serde_json::to_vec(&json!({
        "peers": [
            {
                "public_key": env.peer2_key,
                "allowed_ips": ["10.99.0.3/32"]
            },
            {
                "public_key": peer3,
                "allowed_ips": ["10.99.0.4/32"],
                "persistent_keepalive": 20,
                "comment": "Peer Three"
            }
        ]
    }))
    .unwrap();
    let sync_resp1 = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers/sync".into(),
            authorization: None,
            body: sync_body.clone(),
        },
        local_ctx(),
    );
    assert_eq!(sync_resp1.status, 200);
    let s1: Value = serde_json::from_slice(&sync_resp1.body).unwrap();
    assert_eq!(s1["added"], 1);
    assert_eq!(s1["unchanged"], 1);
    assert_eq!(s1["removed"], 0);

    // Second identical sync is a full no-op (`unchanged: 2`)
    let sync_resp2 = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers/sync".into(),
            authorization: None,
            body: sync_body,
        },
        local_ctx(),
    );
    let s2: Value = serde_json::from_slice(&sync_resp2.body).unwrap();
    assert_eq!(s2["added"], 0);
    assert_eq!(s2["updated"], 0);
    assert_eq!(s2["unchanged"], 2);

    // 4. Remove peer 3 cleanly
    let rm_resp = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers/remove".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({ "public_key": peer3 })).unwrap(),
        },
        local_ctx(),
    );
    assert_eq!(rm_resp.status, 200);
    let rm_json: Value = serde_json::from_slice(&rm_resp.body).unwrap();
    assert_eq!(rm_json["removed_from_config"], true);
    assert!(!fs::read_to_string(&env.wg_conf).unwrap().contains(&peer3));
}

#[cfg(unix)]
#[tokio::test]
async fn real_unix_socket_end_to_end_flow() {
    use crate::server::spawn_unix_listener;
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new("unix-e2e", vec![]);
    let sock_path = env.dir.join("control.sock");
    let (tx, rx) = watch::channel(false);

    let (bound, handle) = spawn_unix_listener(&sock_path, env.state.clone(), rx)
        .await
        .unwrap();

    // Verify socket has strict 0660 permissions.
    let mode = fs::metadata(&bound).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660);

    // 1. GET /v1/health
    let (st, health) = send_unix_request(&bound, Method::GET, "/v1/health", None).await;
    assert_eq!(st, 200);
    assert_eq!(health["ok"], true);
    assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));

    // 2. GET /v1/status
    let (st, status) = send_unix_request(&bound, Method::GET, "/v1/status", None).await;
    assert_eq!(st, 200);
    assert_eq!(status["interface"], "wg0");
    assert_eq!(status["running"], true);
    assert_eq!(status["peer_count"], 2);
    assert_eq!(status["active_peer_count"], 1);

    // 3. POST /v1/peers (add peer 4 with PSK)
    let peer4 = test_key(40);
    let peer4_psk = test_key(41);
    let (st, add_res) = send_unix_request(
        &bound,
        Method::POST,
        "/v1/peers",
        Some(json!({
            "public_key": peer4,
            "preshared_key": peer4_psk,
            "allowed_ips": ["10.99.0.10/32"],
            "persistent_keepalive": 25,
            "comment": "Unix Socket Peer"
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(add_res["persisted"], true);

    // 4. GET /v1/peers shows 3 peers and comment
    let (st, peers_res) = send_unix_request(&bound, Method::GET, "/v1/peers", None).await;
    assert_eq!(st, 200);
    assert_eq!(peers_res["peers"].as_array().unwrap().len(), 3);

    // 5. Graceful shutdown cleans up the Unix socket file.
    let _ = tx.send(true);
    let _ = handle.join.await;
    assert!(!bound.exists());
}

#[tokio::test]
async fn real_https_tls_loopback_end_to_end_flow() {
    let env = TestEnv::new("https-e2e", vec!["127.0.0.1/32".into()]);
    let tls_cfg = load_tls_server_config(&env.tls_cert_path, &env.tls_key_path).unwrap();
    let (tx, rx) = watch::channel(false);

    let (bound_addr, handle) = spawn_https_listener("127.0.0.1:0", tls_cfg, env.state.clone(), rx)
        .await
        .unwrap();

    // 1. Unauthenticated request over real TLS -> 401
    let (st, body) = send_https_request(
        bound_addr,
        &env.tls_fingerprint,
        Method::GET,
        "/v1/health",
        None,
        None,
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(body["error"], "unauthorized");

    // 2. Wrong Bearer token over real TLS -> 401
    let (st, _) = send_https_request(
        bound_addr,
        &env.tls_fingerprint,
        Method::GET,
        "/v1/status",
        Some("wvpn_wrong_token"),
        None,
    )
    .await;
    assert_eq!(st, 401);

    // 3. Valid Bearer token + pinned SHA-256 cert -> 200 on /v1/adopt and /v1/peers/pause + resume
    let (st, adopt) = send_https_request(
        bound_addr,
        &env.tls_fingerprint,
        Method::POST,
        "/v1/adopt",
        Some(&env.token),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(adopt["adopted"], true);
    assert_eq!(adopt["peers"].as_array().unwrap().len(), 2);

    let (st, pause) = send_https_request(
        bound_addr,
        &env.tls_fingerprint,
        Method::POST,
        "/v1/peers/pause",
        Some(&env.token),
        Some(json!({ "public_key": env.peer1_key })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(pause["action"], "paused");

    let (st, resume) = send_https_request(
        bound_addr,
        &env.tls_fingerprint,
        Method::POST,
        "/v1/peers/resume",
        Some(&env.token),
        Some(json!({ "public_key": env.peer1_key })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(resume["action"], "resumed");

    let _ = tx.send(true);
    let _ = handle.join.await;
}

#[tokio::test]
async fn real_https_tls_rejects_disallowed_cidr_client() {
    // Allowlist excludes 127.0.0.1 so loopback client must receive 403 Forbidden.
    let env = TestEnv::new("https-cidr-deny", vec!["10.250.0.0/16".into()]);
    let tls_cfg = load_tls_server_config(&env.tls_cert_path, &env.tls_key_path).unwrap();
    let (tx, rx) = watch::channel(false);

    let (bound_addr, handle) = spawn_https_listener("127.0.0.1:0", tls_cfg, env.state.clone(), rx)
        .await
        .unwrap();

    let (st, body) = send_https_request(
        bound_addr,
        &env.tls_fingerprint,
        Method::GET,
        "/v1/health",
        Some(&env.token),
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(body["error"], "ip_not_allowed");

    let _ = tx.send(true);
    let _ = handle.join.await;
}

#[test]
fn pause_idempotency_and_unknown_peer_errors() {
    let env = TestEnv::new("pause-edge", vec![]);
    let ctx = || RequestContext {
        transport: TransportKind::UnixSocket,
        peer_ip: None,
    };
    let unknown = test_key(77);

    // Pausing unknown peer -> 404
    let r = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers/pause".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({ "public_key": unknown })).unwrap(),
        },
        ctx(),
    );
    assert_eq!(r.status, 404);

    // Resuming non-paused peer -> 404
    let r = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers/resume".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({ "public_key": env.peer1_key })).unwrap(),
        },
        ctx(),
    );
    assert_eq!(r.status, 404);

    // Double pause is idempotent
    let p1 = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers/pause".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({ "public_key": env.peer2_key })).unwrap(),
        },
        ctx(),
    );
    assert_eq!(p1.status, 200);
    let p1_json: Value = serde_json::from_slice(&p1.body).unwrap();
    assert_eq!(p1_json["already_paused"], false);

    let p2 = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers/pause".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({ "public_key": env.peer2_key })).unwrap(),
        },
        ctx(),
    );
    assert_eq!(p2.status, 200);
    let p2_json: Value = serde_json::from_slice(&p2.body).unwrap();
    assert_eq!(p2_json["already_paused"], true);

    // Removing a paused peer cleans up paused store too
    let rm = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers/remove".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({ "public_key": env.peer2_key })).unwrap(),
        },
        ctx(),
    );
    assert_eq!(rm.status, 200);
    let rm_json: Value = serde_json::from_slice(&rm.body).unwrap();
    assert_eq!(rm_json["removed_from_paused"], true);
}

#[test]
fn sync_prune_true_removes_unlisted_peers_and_rejects_duplicates() {
    let env = TestEnv::new("sync-prune", vec![]);
    let ctx = || RequestContext {
        transport: TransportKind::UnixSocket,
        peer_ip: None,
    };

    // Duplicate peer in sync payload fails closed with 400
    let dup = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers/sync".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({
                "peers": [
                    { "public_key": env.peer1_key, "allowed_ips": ["10.99.0.2/32"] },
                    { "public_key": env.peer1_key, "allowed_ips": ["10.99.0.2/32"] }
                ]
            }))
            .unwrap(),
        },
        ctx(),
    );
    assert_eq!(dup.status, 400);

    // Prune=true keeps peer1 and removes peer2
    let prune = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers/sync".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({
                "prune": true,
                "peers": [
                    { "public_key": env.peer1_key, "allowed_ips": ["10.99.0.2/32"] }
                ]
            }))
            .unwrap(),
        },
        ctx(),
    );
    assert_eq!(prune.status, 200);
    let pj: Value = serde_json::from_slice(&prune.body).unwrap();
    assert_eq!(pj["removed"], 1);
    assert_eq!(env.backend.show_dump("wg0").unwrap().peers.len(), 1);
    assert!(!fs::read_to_string(&env.wg_conf).unwrap().contains(&env.peer2_key));
}

#[test]
fn unknown_route_returns_404_and_invalid_json_returns_400() {
    let env = TestEnv::new("errors", vec![]);
    let ctx = || RequestContext {
        transport: TransportKind::UnixSocket,
        peer_ip: None,
    };

    let r404 = handle_request(
        &env.state,
        ApiRequest {
            method: "GET".into(),
            path: "/v1/does-not-exist".into(),
            authorization: None,
            body: Vec::new(),
        },
        ctx(),
    );
    assert_eq!(r404.status, 404);

    let r400 = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/peers".into(),
            authorization: None,
            body: b"{not valid json".to_vec(),
        },
        ctx(),
    );
    assert_eq!(r400.status, 400);
}

#[test]
fn upstream_lifecycle_redacts_secrets_isolates_wg0_and_auto_assigns_tables() {
    let env = TestEnv::new("upstream-lifecycle", vec![]);
    let before_wg0_hash = sha256_hex(&fs::read(&env.wg_conf).unwrap());
    let ctx = || RequestContext {
        transport: TransportKind::UnixSocket,
        peer_ip: None,
    };

    let up_priv = test_key(61);
    let up_peer = test_key(62);
    let up_psk = test_key(63);

    // 1. Create first upstream -> auto table_id=201, fwmark=0x201 (513), interface=wgu201
    let r1 = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/upstreams".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({
                "slug": "pia-uk",
                "private_key": up_priv,
                "address_cidr": "10.200.0.2/32",
                "peer_public_key": up_peer,
                "preshared_key": up_psk,
                "endpoint": "198.51.100.10:1337",
                "dns_servers": ["10.0.0.243"],
                "mtu": 1420,
                "persistent_keepalive": 25,
                "kill_switch": true,
                "enabled": true
            }))
            .unwrap(),
        },
        ctx(),
    );
    assert_eq!(r1.status, 200);
    let r1_text = String::from_utf8(r1.body.clone()).unwrap();
    assert!(!r1_text.contains(&up_priv));
    assert!(!r1_text.contains(&up_psk));

    let j1: Value = serde_json::from_slice(&r1.body).unwrap();
    assert_eq!(j1["ok"], true);
    assert_eq!(j1["upstream"]["slug"], "pia-uk");
    assert_eq!(j1["upstream"]["interface"], "wgu201");
    assert_eq!(j1["upstream"]["table_id"], 201);
    assert_eq!(j1["upstream"]["fwmark"], 0x201);
    assert_eq!(j1["upstream"]["running"], true);
    assert_eq!(j1["upstream"]["enabled"], true);
    assert_eq!(j1["upstream"]["kill_switch"], true);
    assert!(env.upstream_backend.is_running("wgu201"));

    // Verify upstreams.json exists with 0600 permissions.
    let upstreams_file = env.dir.join("upstreams.json");
    assert!(upstreams_file.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&upstreams_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. Second upstream auto-assigns table_id=202, interface=wgu202, fwmark=0x202
    let r2 = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/upstreams".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({
                "slug": "mullvad-se",
                "private_key": test_key(64),
                "address_cidr": "10.64.0.2/32,fc00:bbbb::2/128",
                "peer_public_key": test_key(65),
                "endpoint": "se-got.relays.mullvad.net:51820"
            }))
            .unwrap(),
        },
        ctx(),
    );
    assert_eq!(r2.status, 200);
    let j2: Value = serde_json::from_slice(&r2.body).unwrap();
    assert_eq!(j2["upstream"]["table_id"], 202);
    assert_eq!(j2["upstream"]["interface"], "wgu202");
    assert_eq!(j2["upstream"]["fwmark"], 0x202);

    // 3. Conflict check: reusing table_id 201 for a different slug returns 409
    let conflict = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/upstreams".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({
                "slug": "proton-ch",
                "table_id": 201,
                "private_key": test_key(66),
                "address_cidr": "10.2.0.2/32",
                "peer_public_key": test_key(67),
                "endpoint": "198.51.100.20:51820"
            }))
            .unwrap(),
        },
        ctx(),
    );
    assert_eq!(conflict.status, 409);

    // 4. Disable pia-uk -> tears down wgu201 while keeping table_id=201
    let r_disable = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/upstreams".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({
                "slug": "pia-uk",
                "private_key": up_priv,
                "address_cidr": "10.200.0.2/32",
                "peer_public_key": up_peer,
                "endpoint": "198.51.100.10:1337",
                "enabled": false
            }))
            .unwrap(),
        },
        ctx(),
    );
    assert_eq!(r_disable.status, 200);
    let jd: Value = serde_json::from_slice(&r_disable.body).unwrap();
    assert_eq!(jd["upstream"]["table_id"], 201);
    assert_eq!(jd["upstream"]["enabled"], false);
    assert_eq!(jd["upstream"]["running"], false);
    assert!(!env.upstream_backend.is_running("wgu201"));

    // 5. GET /v1/upstreams lists both without secrets
    let list = handle_request(
        &env.state,
        ApiRequest {
            method: "GET".into(),
            path: "/v1/upstreams".into(),
            authorization: None,
            body: Vec::new(),
        },
        ctx(),
    );
    assert_eq!(list.status, 200);
    let list_text = String::from_utf8(list.body.clone()).unwrap();
    assert!(!list_text.contains(&up_priv));
    assert!(!list_text.contains(&up_psk));
    let lj: Value = serde_json::from_slice(&list.body).unwrap();
    assert_eq!(lj["ok"], true);
    assert_eq!(lj["upstreams"].as_array().unwrap().len(), 2);
    assert_eq!(lj["routing"]["nft_table"], "walkabout_vpn_pbr");

    // 6. Remove mullvad-se
    let rm = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/upstreams/remove".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({ "slug": "mullvad-se" })).unwrap(),
        },
        ctx(),
    );
    assert_eq!(rm.status, 200);
    let rmj: Value = serde_json::from_slice(&rm.body).unwrap();
    assert_eq!(rmj["ok"], true);
    assert_eq!(rmj["removed"], "mullvad-se");
    assert!(!env.upstream_backend.is_running("wgu202"));

    // 7. Primary wg0.conf and wg0 backend MUST be 100% untouched.
    assert_eq!(sha256_hex(&fs::read(&env.wg_conf).unwrap()), before_wg0_hash);
    assert!(env.backend.recorded_calls().is_empty());
}

#[test]
fn upstream_validation_rejects_primary_interface_bad_table_and_injections() {
    let env = TestEnv::new("upstream-validate", vec![]);
    let ctx = || RequestContext {
        transport: TransportKind::UnixSocket,
        peer_ip: None,
    };

    let bad_payloads = vec![
        // Attempting to hijack primary interface wg0
        json!({
            "slug": "hijack",
            "interface": "wg0",
            "private_key": test_key(70),
            "address_cidr": "10.0.0.2/32",
            "peer_public_key": test_key(71),
            "endpoint": "198.51.100.1:51820"
        }),
        // Out-of-range routing table ID
        json!({
            "slug": "bad-tid",
            "table_id": 199,
            "private_key": test_key(70),
            "address_cidr": "10.0.0.2/32",
            "peer_public_key": test_key(71),
            "endpoint": "198.51.100.1:51820"
        }),
        json!({
            "slug": "bad-tid-hi",
            "table_id": 251,
            "private_key": test_key(70),
            "address_cidr": "10.0.0.2/32",
            "peer_public_key": test_key(71),
            "endpoint": "198.51.100.1:51820"
        }),
        // Shell metacharacters in slug / interface / endpoint
        json!({
            "slug": "bad;slug",
            "private_key": test_key(70),
            "address_cidr": "10.0.0.2/32",
            "peer_public_key": test_key(71),
            "endpoint": "198.51.100.1:51820"
        }),
        json!({
            "slug": "ok-slug",
            "interface": "wgu201;sh",
            "private_key": test_key(70),
            "address_cidr": "10.0.0.2/32",
            "peer_public_key": test_key(71),
            "endpoint": "198.51.100.1:51820"
        }),
        json!({
            "slug": "ok-slug",
            "private_key": test_key(70),
            "address_cidr": "10.0.0.2/32",
            "peer_public_key": test_key(71),
            "endpoint": "evil.com;rm -rf /:51820"
        }),
    ];

    for payload in bad_payloads {
        let resp = handle_request(
            &env.state,
            ApiRequest {
                method: "POST".into(),
                path: "/v1/upstreams".into(),
                authorization: None,
                body: serde_json::to_vec(&payload).unwrap(),
            },
            ctx(),
        );
        assert_eq!(resp.status, 400);
    }

    assert!(env.upstream_backend.recorded_calls().is_empty());
    assert_eq!(env.pbr_backend.applied_count(), 0);
}

#[test]
fn routing_sync_generates_nftables_handles_kill_switch_and_dns_warnings() {
    let env = TestEnv::new("routing-pbr", vec![]);
    let ctx = || RequestContext {
        transport: TransportKind::UnixSocket,
        peer_ip: None,
    };

    // 1. Add upstream pia-uk (running, kill_switch=true)
    let up_resp = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/upstreams".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({
                "slug": "pia-uk",
                "private_key": test_key(80),
                "address_cidr": "10.200.0.2/32",
                "peer_public_key": test_key(81),
                "endpoint": "198.51.100.10:1337",
                "kill_switch": true,
                "enabled": true
            }))
            .unwrap(),
        },
        ctx(),
    );
    assert_eq!(up_resp.status, 200);

    // Seed mock DNS (dual-stack + one failing domain for graceful warning)
    env.dns_resolver.set_records(
        "bbc.co.uk",
        vec![
            IpAddr::V4(Ipv4Addr::new(151, 101, 0, 81)),
            IpAddr::V6(Ipv6Addr::new(0x2a04, 0x4e42, 0, 0, 0, 0, 0, 0x81)),
        ],
    );
    env.dns_resolver
        .set_error("nxdomain.invalid", "NXDOMAIN");

    // 2. Sync rules (global + per-user with bare IP and CIDR, int and string IDs)
    let sync = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/routing/sync".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({
                "rules": [
                    {
                        "id": 1,
                        "upstream_slug": "pia-uk",
                        "scope": "global",
                        "source_ips": [],
                        "domains": ["bbc.co.uk", "nxdomain.invalid"],
                        "cidrs": ["198.51.100.0/24"],
                        "enabled": true
                    },
                    {
                        "id": "rule-user-alice",
                        "upstream_slug": "pia-uk",
                        "scope": "user",
                        "source_ips": ["10.99.0.2", "10.99.0.3/32"],
                        "domains": [],
                        "cidrs": ["203.0.113.0/24"],
                        "enabled": true
                    }
                ]
            }))
            .unwrap(),
        },
        ctx(),
    );
    assert_eq!(sync.status, 200);
    let sj: Value = serde_json::from_slice(&sync.body).unwrap();
    assert_eq!(sj["ok"], true);
    assert_eq!(sj["applied_rules"], 2);
    assert_eq!(sj["resolved_v4_count"], 3);
    assert_eq!(sj["resolved_v6_count"], 1);
    assert_eq!(sj["warnings"].as_array().unwrap().len(), 1);

    // Check generated nftables script
    let script = env.pbr_backend.last_script().unwrap();
    assert!(script.contains("table inet walkabout_vpn_pbr"));
    assert!(script.contains("iifname \"wg0\" ip daddr @pbr_v4_"));
    assert!(script.contains("meta mark set 0x201"));
    assert!(script.contains("ip saddr { 10.99.0.2/31 }")); // 10.99.0.2/32 + 10.99.0.3/32 aggregated!
    assert!(script.contains("iifname \"wg0\" ip6 daddr @pbr_v6_"));
    assert!(script.contains("oifname \"wgu201\" masquerade"));
    assert!(!script.contains(" drop\n"));

    // Verify GET /v1/upstreams reflects routing stats
    let list = handle_request(
        &env.state,
        ApiRequest {
            method: "GET".into(),
            path: "/v1/upstreams".into(),
            authorization: None,
            body: Vec::new(),
        },
        ctx(),
    );
    let lj: Value = serde_json::from_slice(&list.body).unwrap();
    assert_eq!(lj["routing"]["rule_count"], 2);
    assert_eq!(lj["routing"]["resolved_v4_count"], 3);
    assert_eq!(lj["routing"]["resolved_v6_count"], 1);
    assert!(lj["routing"]["last_refresh_at"].as_u64().is_some());
    assert_eq!(lj["routing"]["nft_table"], "walkabout_vpn_pbr");

    // 3. Simulate upstream tunnel drop while enabled=true & kill_switch=true -> fail-closed drop!
    env.upstream_backend
        .set_runtime_status("wgu201", UpstreamRuntimeStatus::default());
    let changed = env.state.refresh_pbr_if_changed().unwrap();
    assert!(changed);
    let ks_script = env.pbr_backend.last_script().unwrap();
    assert!(ks_script.contains(" drop\n"));
    assert!(!ks_script.contains("meta mark set 0x201"));
    assert!(!ks_script.contains("oifname \"wgu201\" masquerade"));
}

#[tokio::test]
async fn background_dns_refresh_reapplies_only_on_ip_change_and_respects_shutdown() {
    let env = TestEnv::new("bg-dns-refresh", vec![]);
    let ctx = || RequestContext {
        transport: TransportKind::UnixSocket,
        peer_ip: None,
    };

    // Bring up upstream and sync a domain rule
    let up = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/upstreams".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({
                "slug": "pia-us",
                "private_key": test_key(85),
                "address_cidr": "10.201.0.2/32",
                "peer_public_key": test_key(86),
                "endpoint": "198.51.100.55:1337"
            }))
            .unwrap(),
        },
        ctx(),
    );
    assert_eq!(up.status, 200);

    env.dns_resolver.set_records(
        "cdn.example.com",
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
    );
    let sync = handle_request(
        &env.state,
        ApiRequest {
            method: "POST".into(),
            path: "/v1/routing/sync".into(),
            authorization: None,
            body: serde_json::to_vec(&json!({
                "rules": [{
                    "id": "cdn-1",
                    "upstream_slug": "pia-us",
                    "scope": "global",
                    "domains": ["cdn.example.com"],
                    "enabled": true
                }]
            }))
            .unwrap(),
        },
        ctx(),
    );
    assert_eq!(sync.status, 200);
    let count_after_sync = env.pbr_backend.applied_count();

    // Start fast interval background task
    let (tx, rx) = watch::channel(false);
    let handle = spawn_dns_refresh_task(env.state.clone(), Duration::from_millis(40), rx);

    // Wait for >=2 ticks with unchanged DNS -> nftables must NOT be reapplied unnecessarily
    tokio::time::sleep(Duration::from_millis(110)).await;
    assert_eq!(env.pbr_backend.applied_count(), count_after_sync);

    // Rotate CDN IP -> background task detects change and reapplies nftables (retaining grace IP!)
    env.dns_resolver.set_records(
        "cdn.example.com",
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))],
    );
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(env.pbr_backend.applied_count(), count_after_sync + 1);
    let updated_script = env.pbr_backend.last_script().unwrap();
    assert!(updated_script.contains("203.0.113.10/32"));
    assert!(updated_script.contains("203.0.113.20/32"));

    // Graceful shutdown via watch channel exits cleanly
    let _ = tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle.join)
        .await
        .expect("background refresh task did not shut down cleanly")
        .unwrap();
}

#[tokio::test]
async fn real_https_tls_upstream_and_routing_endpoints_end_to_end() {
    let env = TestEnv::new("https-upstream-e2e", vec!["127.0.0.1/32".into()]);
    let tls_cfg = load_tls_server_config(&env.tls_cert_path, &env.tls_key_path).unwrap();
    let (tx, rx) = watch::channel(false);

    let (bound_addr, handle) = spawn_https_listener("127.0.0.1:0", tls_cfg, env.state.clone(), rx)
        .await
        .unwrap();

    env.dns_resolver.set_records(
        "ipleak.net",
        vec![IpAddr::V4(Ipv4Addr::new(95, 85, 16, 212))],
    );

    let priv_key = test_key(91);
    let (st, created) = send_https_request(
        bound_addr,
        &env.tls_fingerprint,
        Method::POST,
        "/v1/upstreams",
        Some(&env.token),
        Some(json!({
            "slug": "pia-nl",
            "private_key": priv_key,
            "address_cidr": "10.205.0.2/32",
            "peer_public_key": test_key(92),
            "endpoint": "198.51.100.77:1337"
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(created["upstream"]["slug"], "pia-nl");
    assert_eq!(created["upstream"]["interface"], "wgu201");
    assert!(created["upstream"].get("private_key").is_none());

    let (st, synced) = send_https_request(
        bound_addr,
        &env.tls_fingerprint,
        Method::POST,
        "/v1/routing/sync",
        Some(&env.token),
        Some(json!({
            "rules": [{
                "id": "leak-check",
                "upstream_slug": "pia-nl",
                "scope": "global",
                "domains": ["ipleak.net"],
                "enabled": true
            }]
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(synced["applied_rules"], 1);
    assert_eq!(synced["resolved_v4_count"], 1);

    let (st, listed) = send_https_request(
        bound_addr,
        &env.tls_fingerprint,
        Method::GET,
        "/v1/upstreams",
        Some(&env.token),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(listed["upstreams"].as_array().unwrap().len(), 1);
    assert_eq!(listed["routing"]["rule_count"], 1);

    let (st, removed) = send_https_request(
        bound_addr,
        &env.tls_fingerprint,
        Method::POST,
        "/v1/upstreams/remove",
        Some(&env.token),
        Some(json!({ "slug": "pia-nl" })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(removed["removed"], "pia-nl");

    let _ = tx.send(true);
    let _ = handle.join.await;
}

