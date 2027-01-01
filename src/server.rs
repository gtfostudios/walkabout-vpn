// HTTP/1.1 transport listeners for walkabout-vpn:
// - Linux/Unix domain socket (`0660`, local trust)
// - Windows Named Pipe (DACL restricting access to SYSTEM and Administrators)
// - Cross-platform Remote HTTPS TLS listener (`rustls` + `tokio-rustls`, Bearer + CIDR)

use crate::api::{
    ApiRequest, ApiResponse, ApiState, MAX_BODY_BYTES, RequestContext, TransportKind,
    handle_request,
};
use crate::routing::DNS_REFRESH_INTERVAL_SECS;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Handle to a running listener task for tests or coordinated graceful shutdown.
pub struct ListenerHandle {
    pub join: JoinHandle<()>,
}

/// Build a `rustls::ServerConfig` from PEM certificate chain and private key files.
pub fn load_tls_server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>, String> {
    let cert_bytes = fs::read(cert_path)
        .map_err(|e| format!("failed to read TLS cert '{}': {}", cert_path.display(), e))?;
    let key_bytes = fs::read(key_path)
        .map_err(|e| format!("failed to read TLS key '{}': {}", key_path.display(), e))?;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse PEM certs from '{}': {}", cert_path.display(), e))?;
    if certs.is_empty() {
        return Err(format!("no PEM certificates found in '{}'", cert_path.display()));
    }

    let key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|e| format!("failed to parse PEM private key '{}': {}", key_path.display(), e))?;

    // Explicit ring crypto provider keeps cross-compilation to Linux aarch64 and Windows GNU
    // clean without requiring CMake/NASM toolchains.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure TLS protocol versions: {}", e))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("invalid TLS cert/key pair: {}", e))?;

    Ok(Arc::new(server_config))
}

/// Spawn the Remote HTTPS TLS listener and return its bound `SocketAddr` and task handle.
pub async fn spawn_https_listener(
    listen_addr: &str,
    tls_config: Arc<ServerConfig>,
    state: Arc<ApiState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, ListenerHandle), String> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("failed to bind HTTPS listener '{}': {}", listen_addr, e))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read bound HTTPS address: {}", e))?;
    let acceptor = TlsAcceptor::from(tls_config);

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let (stream, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(_) => continue,
                    };
                    let acceptor = acceptor.clone();
                    let state = state.clone();
                    let peer_ip = peer_addr.ip();
                    tokio::spawn(async move {
                        let tls_stream = match tokio::time::timeout(
                            TLS_HANDSHAKE_TIMEOUT,
                            acceptor.accept(stream),
                        ).await {
                            Ok(Ok(s)) => s,
                            _ => return,
                        };
                        serve_http1_connection(
                            tls_stream,
                            state,
                            TransportKind::RemoteHttps,
                            Some(peer_ip),
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok((bound_addr, ListenerHandle { join }))
}

/// Spawn the Linux/Unix Domain Socket listener (`0660`) and return the bound socket path + handle.
#[cfg(unix)]
pub async fn spawn_unix_listener(
    socket_path: &Path,
    state: Arc<ApiState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(PathBuf, ListenerHandle), String> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use tokio::net::UnixListener;

    // 1. Ensure parent directory exists with restrictive 0750 mode.
    if let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create socket dir '{}': {}", parent.display(), e))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o750));
    }

    // 2. Remove stale socket file only if it is actually a Unix socket (never unlink regular files).
    if let Ok(meta) = fs::symlink_metadata(socket_path) {
        if meta.file_type().is_socket() {
            fs::remove_file(socket_path).map_err(|e| {
                format!(
                    "failed to remove stale socket '{}': {}",
                    socket_path.display(),
                    e
                )
            })?;
        } else {
            return Err(format!(
                "refusing to overwrite non-socket file at '{}'",
                socket_path.display()
            ));
        }
    }

    // 3. Bind and immediately lock permissions to 0660 (owner + service group only).
    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("failed to bind Unix socket '{}': {}", socket_path.display(), e))?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660)).map_err(|e| {
        let _ = fs::remove_file(socket_path);
        format!("failed to chmod 0660 '{}': {}", socket_path.display(), e)
    })?;

    let bound_path = socket_path.to_path_buf();
    let cleanup_path = bound_path.clone();

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let (stream, _) = match accept_res {
                        Ok(pair) => pair,
                        Err(_) => continue,
                    };
                    let state = state.clone();
                    tokio::spawn(async move {
                        serve_http1_connection(
                            stream,
                            state,
                            TransportKind::UnixSocket,
                            None,
                        )
                        .await;
                    });
                }
            }
        }
        let _ = fs::remove_file(&cleanup_path);
    });

    Ok((bound_path, ListenerHandle { join }))
}

/// Spawn the Windows Named Pipe listener with a SYSTEM + Administrators DACL.
#[cfg(windows)]
pub async fn spawn_named_pipe_listener(
    pipe_name: &str,
    state: Arc<ApiState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(String, ListenerHandle), String> {
    use std::ffi::c_void;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    fn create_pipe_instance(pipe_name: &str, first: bool) -> Result<NamedPipeServer, String> {
        // SDDL grants Generic All only to SYSTEM (SY) and Builtin Administrators (BA).
        let sddl: Vec<u16> = "D:(A;;GA;;;SY)(A;;GA;;;BA)\0".encode_utf16().collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

        // SAFETY: `sddl` is a valid NUL-terminated UTF-16 string and `sd` receives a LocalAlloc
        // security descriptor freed unconditionally via `LocalFree` before returning.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1, // SDDL_REVISION_1
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err("failed to build Windows Named Pipe security descriptor".into());
        }

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first);
        // SAFETY: `sa` points to the valid security descriptor `sd` for the duration of the call.
        let res = unsafe {
            opts.create_with_security_attributes_raw(pipe_name, (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>())
        };

        // SAFETY: `sd` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe {
            LocalFree(sd as *mut c_void);
        }

        res.map_err(|e| format!("failed to create named pipe '{}': {}", pipe_name, e))
    }

    let mut server = create_pipe_instance(pipe_name, true)?;
    let pipe_owned = pipe_name.to_string();
    let pipe_loop = pipe_owned.clone();

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                connect_res = server.connect() => {
                    if connect_res.is_err() {
                        break;
                    }
                    let connected = server;
                    server = match create_pipe_instance(&pipe_loop, false) {
                        Ok(next) => next,
                        Err(_) => break,
                    };
                    let state = state.clone();
                    tokio::spawn(async move {
                        serve_http1_connection(
                            connected,
                            state,
                            TransportKind::NamedPipe,
                            None,
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok((pipe_owned, ListenerHandle { join }))
}

/// Serve HTTP/1.1 requests over any async stream (Unix socket, Named Pipe, or TLS stream).
async fn serve_http1_connection<S>(
    stream: S,
    state: Arc<ApiState>,
    transport: TransportKind,
    peer_ip: Option<IpAddr>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let state = state.clone();
        async move {
            let method = req.method().as_str().to_string();
            let path = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| "/".to_string());
            let authorization = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);

            let limited = Limited::new(req.into_body(), MAX_BODY_BYTES);
            let body_bytes = match limited.collect().await {
                Ok(collected) => collected.to_bytes().to_vec(),
                Err(_) => {
                    let resp = ApiResponse::error(
                        413,
                        "payload_too_large",
                        "request body exceeds 1 MiB limit",
                    );
                    return Ok::<_, std::convert::Infallible>(to_hyper_response(resp));
                }
            };

            let api_req = ApiRequest {
                method,
                path,
                authorization,
                body: body_bytes,
            };
            let ctx = RequestContext { transport, peer_ip };
            let api_resp = tokio::task::spawn_blocking(move || handle_request(&state, api_req, ctx))
                .await
                .unwrap_or_else(|_| {
                    ApiResponse::error(500, "internal_error", "request handler panicked")
                });

            Ok::<_, std::convert::Infallible>(to_hyper_response(api_resp))
        }
    });

    let _ = http1::Builder::new()
        .keep_alive(true)
        .serve_connection(io, service)
        .await;
}

fn to_hyper_response(resp: ApiResponse) -> Response<Full<Bytes>> {
    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header("X-Content-Type-Options", "nosniff")
        .body(Full::new(Bytes::from(resp.body)))
        .unwrap()
}

/// Spawn the periodic background DNS refresh task (every 300s in production) that
/// re-resolves routing rule domains and reapplies `nftables` only when IPs or tunnel state change.
pub fn spawn_dns_refresh_task(
    state: Arc<ApiState>,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> ListenerHandle {
    let join = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume immediate t=0 tick so first refresh runs after `interval`.
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let st = state.clone();
                    match tokio::task::spawn_blocking(move || st.refresh_pbr_if_changed()).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(err)) => {
                            eprintln!("walkabout-vpn: background PBR DNS refresh error: {}", err);
                        }
                        Err(err) => {
                            eprintln!("walkabout-vpn: background PBR DNS refresh task failed: {}", err);
                        }
                    }
                }
            }
        }
    });

    ListenerHandle { join }
}

/// Run the full daemon (local socket/pipe + optional remote HTTPS + PBR DNS refresh) until shutdown signal fires.
pub async fn run_daemon(
    state: Arc<ApiState>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let mut handles: Vec<ListenerHandle> = Vec::new();

    // 1. Start local control listener (Unix socket on Unix, Named Pipe on Windows).
    #[cfg(unix)]
    {
        let socket_path = PathBuf::from(&state.config.unix_socket);
        let (bound, handle) =
            spawn_unix_listener(&socket_path, state.clone(), shutdown_rx.clone()).await?;
        eprintln!("walkabout-vpn: listening on unix://{}", bound.display());
        handles.push(handle);
    }

    #[cfg(windows)]
    {
        let (bound, handle) = spawn_named_pipe_listener(
            &state.config.named_pipe,
            state.clone(),
            shutdown_rx.clone(),
        )
        .await?;
        eprintln!("walkabout-vpn: listening on {}", bound);
        handles.push(handle);
    }

    // 2. Start optional Remote HTTPS TLS listener.
    if state.config.remote.enabled {
        let cert_path = state
            .config
            .remote
            .tls_cert
            .as_deref()
            .ok_or_else(|| "remote.enabled is true but remote.tls_cert is not set".to_string())?;
        let key_path = state
            .config
            .remote
            .tls_key
            .as_deref()
            .ok_or_else(|| "remote.enabled is true but remote.tls_key is not set".to_string())?;
        if state
            .config
            .remote
            .token_sha256
            .as_deref()
            .unwrap_or("")
            .is_empty()
        {
            return Err(
                "remote.enabled is true but remote.token_sha256 is empty (run `walkabout-vpn init --enable-remote` or `token rotate`)".into(),
            );
        }

        let tls_cfg = load_tls_server_config(cert_path, key_path)?;
        let (bound, handle) = spawn_https_listener(
            &state.config.remote.listen,
            tls_cfg,
            state.clone(),
            shutdown_rx.clone(),
        )
        .await?;
        eprintln!("walkabout-vpn: remote HTTPS listening on https://{}", bound);
        handles.push(handle);
    }

    // 3. Start background DNS refresh & PBR convergence interval task (every 300s).
    handles.push(spawn_dns_refresh_task(
        state.clone(),
        Duration::from_secs(DNS_REFRESH_INTERVAL_SECS),
        shutdown_rx.clone(),
    ));

    // 4. Wait for SIGINT / SIGTERM or external shutdown notification.
    let mut wait_rx = shutdown_rx.clone();
    tokio::select! {
        _ = wait_for_os_signal() => {
            let _ = shutdown_tx.send(true);
        }
        _ = async {
            while !*wait_rx.borrow() {
                if wait_rx.changed().await.is_err() {
                    break;
                }
            }
        } => {}
    }

    // 5. Join listener & background tasks so Unix socket cleanup runs cleanly.
    for handle in handles {
        let _ = tokio::time::timeout(Duration::from_secs(5), handle.join).await;
    }
    Ok(())
}

async fn wait_for_os_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
