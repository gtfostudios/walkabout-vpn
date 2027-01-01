// walkabout-vpn CLI entry point: serve, init, token rotate, status, and doctor.

use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use serde_json::json;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use tokio::sync::watch;
use walkabout_vpn::api::ApiState;
use walkabout_vpn::auth::{
    generate_bearer_token, generate_self_signed_tls_cert, inspect_tls_cert_pem,
};
use walkabout_vpn::config::{
    Config, RemoteConfig, default_daemon_config_path, default_wg_config_path_for,
    write_file_atomic_0600, write_file_atomic_mode,
};
use walkabout_vpn::config_file::WgConfigDocument;
use walkabout_vpn::routing::{RealDnsResolver, RealPbrBackend, detect_nft_binary};
use walkabout_vpn::server::run_daemon;
use walkabout_vpn::upstream::{RealUpstreamBackend, detect_ip_binary};
use walkabout_vpn::validate::{validate_cidr_list, validate_interface_name, validate_sha256_hex};
use walkabout_vpn::wireguard::{RealWgBackend, WgBackend, read_ip_forward};

#[derive(Debug, Parser)]
#[command(
    name = "walkabout-vpn",
    version,
    about = "Standalone non-destructive WireGuard control daemon for Walkabout"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the control daemon (Unix socket / Windows named pipe + optional remote HTTPS).
    Serve(ServeArgs),
    /// Initialize TOML configuration and optional remote TLS cert + bearer token.
    Init(InitArgs),
    /// Manage remote API bearer tokens.
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
    /// Show live WireGuard interface and daemon status.
    Status(StatusArgs),
    /// Run host diagnostics (wg binary, interface, forwarding, permissions, TLS cert).
    Doctor(DoctorArgs),
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Path to daemon TOML configuration file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Run in foreground (skip Windows SCM service dispatcher on Windows).
    #[arg(long)]
    foreground: bool,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Path to write daemon TOML configuration file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// WireGuard interface name to manage.
    #[arg(long, default_value = "wg0")]
    interface: String,
    /// Optional explicit path to WireGuard interface config (default: /etc/wireguard/<iface>.conf).
    #[arg(long)]
    wg_config: Option<PathBuf>,
    /// Adopt an existing WireGuard interface non-destructively (default: true).
    #[arg(long, default_value_t = false)]
    adopt: bool,
    /// Disable adopt_existing mode (defaults to true otherwise).
    #[arg(long, default_value_t = false)]
    no_adopt: bool,
    /// Enable the remote HTTPS TLS control listener.
    #[arg(long, default_value_t = false)]
    enable_remote: bool,
    /// Bind address for the remote HTTPS listener.
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: String,
    /// Restrict remote HTTPS access to one or more CIDRs (repeatable).
    #[arg(long = "allow-cidr")]
    allow_cidr: Vec<String>,
    /// Emit JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum TokenAction {
    /// Generate a new bearer token and atomically update token_sha256 in config.toml.
    Rotate(TokenRotateArgs),
}

#[derive(Debug, Args)]
struct TokenRotateArgs {
    /// Path to daemon TOML configuration file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Emit JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusArgs {
    /// Path to daemon TOML configuration file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Emit JSON output.
    #[arg(long, conflicts_with = "ai")]
    json: bool,
    /// Emit compact single-line key=value output for agents and scripts.
    #[arg(long, conflicts_with = "json")]
    ai: bool,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Path to daemon TOML configuration file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Emit JSON output.
    #[arg(long, conflicts_with = "ai")]
    json: bool,
    /// Emit compact agent-friendly output.
    #[arg(long, conflicts_with = "json")]
    ai: bool,
}

#[derive(Debug, Serialize)]
struct DoctorCheck {
    name: &'static str,
    status: &'static str,
    detail: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Serve(args) => cmd_serve(args),
        Commands::Init(args) => cmd_init(args),
        Commands::Token {
            action: TokenAction::Rotate(args),
        } => cmd_token_rotate(args),
        Commands::Status(args) => cmd_status(args),
        Commands::Doctor(args) => cmd_doctor(args),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {}", err);
            ExitCode::FAILURE
        }
    }
}

fn cmd_serve(args: ServeArgs) -> Result<(), String> {
    let config_path = args.config.unwrap_or_else(default_daemon_config_path);

    #[cfg(windows)]
    if !args.foreground {
        if let Ok(()) = walkabout_vpn::windows_service::run_windows_service(config_path.clone()) {
            return Ok(());
        }
    }
    #[cfg(not(windows))]
    let _ = args.foreground;

    let config = Config::load(&config_path)?;
    let state_dir = config.effective_state_dir(&config_path);
    let paused_path = config.paused_peers_path(&config_path);
    let wg_bin = config.resolve_wg_bin();
    let backend = Arc::new(RealWgBackend::new(wg_bin.clone(), state_dir.clone()));
    let upstream_backend = Arc::new(RealUpstreamBackend::new(
        wg_bin,
        detect_ip_binary(),
        state_dir.clone(),
    ));
    let pbr_backend = Arc::new(RealPbrBackend::new(detect_nft_binary()));
    let dns_resolver = Arc::new(RealDnsResolver);
    let api_state = Arc::new(ApiState::with_backends(
        config,
        backend,
        paused_path,
        state_dir,
        upstream_backend,
        pbr_backend,
        dns_resolver,
    )?);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {}", e))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    rt.block_on(run_daemon(api_state, shutdown_tx, shutdown_rx))
}

fn cmd_init(args: InitArgs) -> Result<(), String> {
    // 1. Validate inputs fail-closed before creating any files.
    validate_interface_name(&args.interface).map_err(|e| e.to_string())?;
    validate_cidr_list(&args.allow_cidr).map_err(|e| e.to_string())?;

    let config_path = args.config.unwrap_or_else(default_daemon_config_path);
    let config_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    // `adopt_existing` defaults to true unless `--no-adopt` is explicitly requested.
    let _ = args.adopt;
    let adopt_existing = !args.no_adopt;
    let wg_config = args
        .wg_config
        .unwrap_or_else(|| default_wg_config_path_for(&args.interface));

    let mut config = Config {
        interface: args.interface,
        config_path: wg_config,
        adopt_existing,
        remote: RemoteConfig {
            enabled: args.enable_remote,
            listen: args.listen.clone(),
            allowed_cidrs: args.allow_cidr,
            ..RemoteConfig::default()
        },
        ..Config::default()
    };

    // 2. If remote HTTPS is enabled, generate ECDSA P-256 cert/key and a CSPRNG bearer token.
    let mut one_time_token: Option<String> = None;
    let mut tls_cert_sha256: Option<String> = None;

    if args.enable_remote {
        let mut extra_sans: Vec<String> = Vec::new();
        if let Ok(sock) = args.listen.parse::<SocketAddr>() {
            let ip = sock.ip();
            if !ip.is_unspecified() {
                extra_sans.push(ip.to_string());
            }
        }
        if let Ok(host) = std::env::var("HOSTNAME")
            && !host.trim().is_empty()
        {
            extra_sans.push(host.trim().to_string());
        }

        let cert_path = config_dir.join("tls-cert.pem");
        let key_path = config_dir.join("tls-key.pem");
        let generated = generate_self_signed_tls_cert(&extra_sans)?;
        write_file_atomic_mode(&cert_path, generated.cert_pem.as_bytes(), 0o644)?;
        write_file_atomic_0600(&key_path, generated.key_pem.as_bytes())?;

        let (plaintext_token, token_sha256) = generate_bearer_token()?;
        config.remote.tls_cert = Some(cert_path);
        config.remote.tls_key = Some(key_path);
        config.remote.token_sha256 = Some(token_sha256);

        one_time_token = Some(plaintext_token);
        tls_cert_sha256 = Some(generated.fingerprint_sha256);
    }

    // 3. Write config.toml atomically with mode 0600. NEVER touches wg0.conf.
    config.save_atomic(&config_path)?;

    if args.json {
        let out = json!({
            "ok": true,
            "config_path": config_path.display().to_string(),
            "interface": config.interface,
            "wg_config_path": config.config_path.display().to_string(),
            "adopt_existing": config.adopt_existing,
            "remote_enabled": config.remote.enabled,
            "listen": config.remote.listen,
            "allowed_cidrs": config.remote.allowed_cidrs,
            "token": one_time_token,
            "token_sha256": config.remote.token_sha256,
            "tls_cert": config.remote.tls_cert.as_ref().map(|p| p.display().to_string()),
            "tls_key": config.remote.tls_key.as_ref().map(|p| p.display().to_string()),
            "tls_cert_sha256": tls_cert_sha256,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        println!("Initialized walkabout-vpn configuration: {}", config_path.display());
        println!("  interface:      {}", config.interface);
        println!("  wg_config:      {} (untouched)", config.config_path.display());
        println!("  adopt_existing: {}", config.adopt_existing);
        println!("  remote.enabled: {}", config.remote.enabled);
        if let Some(token) = &one_time_token {
            println!("  remote.listen:  {}", config.remote.listen);
            if let Some(fp) = &tls_cert_sha256 {
                println!("  tls_cert_sha256: {}", fp);
            }
            println!();
            println!("One-time bearer token (save now; only SHA-256 hash is stored):");
            println!("  {}", token);
        }
    }
    Ok(())
}

fn cmd_token_rotate(args: TokenRotateArgs) -> Result<(), String> {
    let config_path = args.config.unwrap_or_else(default_daemon_config_path);
    let mut config = Config::load(&config_path)?;
    let (plaintext_token, token_sha256) = generate_bearer_token()?;
    config.remote.token_sha256 = Some(token_sha256.clone());
    config.save_atomic(&config_path)?;

    if args.json {
        let out = json!({
            "ok": true,
            "config_path": config_path.display().to_string(),
            "token": plaintext_token,
            "token_sha256": token_sha256,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        println!("Rotated remote bearer token in {}", config_path.display());
        println!("  token_sha256: {}", token_sha256);
        println!();
        println!("New one-time bearer token (save now; only SHA-256 hash is stored):");
        println!("  {}", plaintext_token);
        println!("Restart or reload walkabout-vpn to apply the rotated token.");
    }
    Ok(())
}

fn cmd_status(args: StatusArgs) -> Result<(), String> {
    let config_path = args.config.unwrap_or_else(default_daemon_config_path);
    let config = Config::load(&config_path)?;
    let state_dir = config.effective_state_dir(&config_path);
    let backend = RealWgBackend::new(config.resolve_wg_bin(), state_dir);

    let dump = backend.show_dump(&config.interface).ok();
    let cfg_meta = WgConfigDocument::load(&config.config_path)
        .ok()
        .map(|d| d.metadata());
    let (ip_fwd_v4, ip_fwd_v6) = read_ip_forward();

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

    if args.json {
        let out = json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "interface": config.interface,
            "running": running,
            "adopted": config.adopt_existing,
            "public_key": public_key,
            "listen_port": listen_port,
            "address_cidr": address_cidr,
            "peer_count": peer_count,
            "active_peer_count": active_peer_count,
            "remote_enabled": config.remote.enabled,
            "ip_forward_v4": ip_fwd_v4,
            "ip_forward_v6": ip_fwd_v6,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else if args.ai {
        let port_str = listen_port
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".into());
        let fwd4 = opt_bool_flag(ip_fwd_v4);
        let fwd6 = opt_bool_flag(ip_fwd_v6);
        println!(
            "status={} iface={} adopted={} peers={} active={} port={} remote={} ip_fwd_v4={} ip_fwd_v6={}",
            if running { "running" } else { "stopped" },
            config.interface,
            config.adopt_existing,
            peer_count,
            active_peer_count,
            port_str,
            if config.remote.enabled {
                "enabled"
            } else {
                "disabled"
            },
            fwd4,
            fwd6
        );
    } else {
        println!(
            "walkabout-vpn {} ({})",
            env!("CARGO_PKG_VERSION"),
            config.interface
        );
        println!(
            "  interface state: {}",
            if running { "running" } else { "not visible / stopped" }
        );
        println!("  adopted:         {}", config.adopt_existing);
        if let Some(pk) = &public_key {
            println!("  public_key:      {}", pk);
        }
        if let Some(port) = listen_port {
            println!("  listen_port:     {}", port);
        }
        if let Some(addr) = &address_cidr {
            println!("  address_cidr:    {}", addr);
        }
        println!("  peers:           {} total ({} active)", peer_count, active_peer_count);
        println!(
            "  remote HTTPS:    {}",
            if config.remote.enabled {
                &config.remote.listen
            } else {
                "disabled"
            }
        );
        println!(
            "  ip_forward:      v4={} v6={}",
            opt_bool_flag(ip_fwd_v4),
            opt_bool_flag(ip_fwd_v6)
        );
    }
    Ok(())
}

fn cmd_doctor(args: DoctorArgs) -> Result<(), String> {
    let config_path = args.config.unwrap_or_else(default_daemon_config_path);
    let mut checks: Vec<DoctorCheck> = Vec::new();

    // 1. Daemon config file & permissions check.
    let config = match Config::load(&config_path) {
        Ok(cfg) => {
            let perm_note = inspect_unix_mode(&config_path);
            let (status, detail) = match perm_note {
                Some(mode) if mode & 0o007 != 0 => (
                    "warn",
                    format!(
                        "{} loaded, but world permissions set ({:04o}); recommend 0600",
                        config_path.display(),
                        mode
                    ),
                ),
                Some(mode) => (
                    "ok",
                    format!("{} valid (mode {:04o})", config_path.display(), mode),
                ),
                None => ("ok", format!("{} valid", config_path.display())),
            };
            checks.push(DoctorCheck {
                name: "daemon_config",
                status,
                detail,
            });
            cfg
        }
        Err(e) => {
            checks.push(DoctorCheck {
                name: "daemon_config",
                status: "fail",
                detail: e,
            });
            Config::default()
        }
    };

    // 2. WireGuard `wg` binary discovery check.
    let wg_bin = config.resolve_wg_bin();
    match &wg_bin {
        Some(path) => checks.push(DoctorCheck {
            name: "wg_binary",
            status: "ok",
            detail: path.display().to_string(),
        }),
        None => checks.push(DoctorCheck {
            name: "wg_binary",
            status: "warn",
            detail: "wg binary not found in PATH or standard paths".into(),
        }),
    }

    // 3. WireGuard interface visibility check.
    let backend = RealWgBackend::new(wg_bin, config.effective_state_dir(&config_path));
    match backend.show_dump(&config.interface) {
        Ok(dump) => checks.push(DoctorCheck {
            name: "interface",
            status: "ok",
            detail: format!(
                "{} visible ({} peers, port {:?})",
                config.interface,
                dump.peers.len(),
                dump.interface.listen_port
            ),
        }),
        Err(e) => checks.push(DoctorCheck {
            name: "interface",
            status: "warn",
            detail: format!(
                "{} not visible ({}); run with CAP_NET_ADMIN or start WireGuard",
                config.interface, e
            ),
        }),
    }

    // 4. WireGuard config file existence & permissions.
    if config.config_path.exists() {
        match WgConfigDocument::load(&config.config_path) {
            Ok(doc) => {
                let meta = doc.metadata();
                let mode_opt = inspect_unix_mode(&config.config_path);
                let (status, detail) = match mode_opt {
                    Some(m) if m & 0o007 != 0 => (
                        "warn",
                        format!(
                            "{} readable ({} peers), but world permissions set ({:04o})",
                            config.config_path.display(),
                            meta.configured_peer_count,
                            m
                        ),
                    ),
                    Some(m) => (
                        "ok",
                        format!(
                            "{} readable ({} peers, mode {:04o})",
                            config.config_path.display(),
                            meta.configured_peer_count,
                            m
                        ),
                    ),
                    None => (
                        "ok",
                        format!(
                            "{} readable ({} peers)",
                            config.config_path.display(),
                            meta.configured_peer_count
                        ),
                    ),
                };
                checks.push(DoctorCheck {
                    name: "wg_config",
                    status,
                    detail,
                });
            }
            Err(e) => checks.push(DoctorCheck {
                name: "wg_config",
                status: "warn",
                detail: e,
            }),
        }
    } else {
        checks.push(DoctorCheck {
            name: "wg_config",
            status: "warn",
            detail: format!("{} does not exist", config.config_path.display()),
        });
    }

    // 5. Kernel IP forwarding check.
    let (fwd4, fwd6) = read_ip_forward();
    checks.push(DoctorCheck {
        name: "ip_forward",
        status: match fwd4 {
            Some(true) => "ok",
            Some(false) => "warn",
            None => "info",
        },
        detail: format!("v4={} v6={}", opt_bool_flag(fwd4), opt_bool_flag(fwd6)),
    });

    // 6. Control socket directory check (Unix) or Named Pipe check (Windows).
    #[cfg(unix)]
    {
        let sock_path = Path::new(&config.unix_socket);
        let dir = sock_path.parent().unwrap_or_else(|| Path::new("/run"));
        if dir.exists() {
            checks.push(DoctorCheck {
                name: "socket_dir",
                status: "ok",
                detail: format!("{} exists", dir.display()),
            });
        } else {
            checks.push(DoctorCheck {
                name: "socket_dir",
                status: "warn",
                detail: format!(
                    "{} does not exist yet (created by systemd RuntimeDirectory or serve)",
                    dir.display()
                ),
            });
        }
    }
    #[cfg(windows)]
    {
        checks.push(DoctorCheck {
            name: "named_pipe",
            status: "ok",
            detail: config.named_pipe.clone(),
        });
    }

    // 7. Remote HTTPS TLS certificate & bearer token checks.
    if config.remote.enabled {
        match &config.remote.tls_cert {
            Some(cert_path) => match fs::read_to_string(cert_path) {
                Ok(pem) => match inspect_tls_cert_pem(&pem) {
                    Ok(info) => {
                        let status = if info.valid { "ok" } else { "fail" };
                        checks.push(DoctorCheck {
                            name: "tls_cert",
                            status,
                            detail: format!(
                                "valid={} days_remaining={} sha256={}",
                                info.valid, info.days_remaining, info.fingerprint_sha256
                            ),
                        });
                    }
                    Err(e) => checks.push(DoctorCheck {
                        name: "tls_cert",
                        status: "fail",
                        detail: e,
                    }),
                },
                Err(e) => checks.push(DoctorCheck {
                    name: "tls_cert",
                    status: "fail",
                    detail: format!("cannot read '{}': {}", cert_path.display(), e),
                }),
            },
            None => checks.push(DoctorCheck {
                name: "tls_cert",
                status: "fail",
                detail: "remote.enabled is true but remote.tls_cert is unset".into(),
            }),
        }

        match config.remote.token_sha256.as_deref() {
            Some(hash) if validate_sha256_hex("token_sha256", hash).is_ok() => {
                checks.push(DoctorCheck {
                    name: "remote_token",
                    status: "ok",
                    detail: "token_sha256 configured (64-char hex)".into(),
                });
            }
            _ => checks.push(DoctorCheck {
                name: "remote_token",
                status: "fail",
                detail: "remote.token_sha256 missing or invalid".into(),
            }),
        }
    }

    let ok_count = checks.iter().filter(|c| c.status == "ok").count();
    let warn_count = checks.iter().filter(|c| c.status == "warn").count();
    let fail_count = checks.iter().filter(|c| c.status == "fail").count();

    if args.json {
        let out = json!({
            "ok": fail_count == 0,
            "summary": {
                "ok": ok_count,
                "warn": warn_count,
                "fail": fail_count,
            },
            "checks": checks,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else if args.ai {
        println!(
            "doctor_ok={} ok={} warn={} fail={}",
            fail_count == 0,
            ok_count,
            warn_count,
            fail_count
        );
        for c in &checks {
            println!("{}\t{}\t{}", c.name, c.status, c.detail);
        }
    } else {
        println!(
            "walkabout-vpn doctor: {} ok, {} warn, {} fail",
            ok_count, warn_count, fail_count
        );
        for c in &checks {
            println!("  [{:<4}] {:<14} {}", c.status, c.name, c.detail);
        }
    }

    Ok(())
}

fn opt_bool_flag(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "1",
        Some(false) => "0",
        None => "unknown",
    }
}

fn inspect_unix_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}
