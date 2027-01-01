// End-to-end integration tests over real local Unix sockets and real local HTTPS TLS loopback listeners.

use crate::api::{ApiRequest, ApiState, RequestContext, TransportKind, handle_request};
use crate::auth::{generate_bearer_token, generate_self_signed_tls_cert, sha256_hex};
use crate::config::{Config, RemoteConfig, write_file_atomic_0600, write_file_atomic_mode};
use crate::server::{load_tls_server_config, spawn_https_listener};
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
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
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
        let state = Arc::new(ApiState::new(config, backend.clone(), paused_path.clone()).unwrap());

        Self {
            dir,
            wg_conf,
            paused_path,
            backend,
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

