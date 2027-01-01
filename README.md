# walkabout-vpn

Standalone, non-destructive WireGuard control daemon for Walkabout.

`walkabout-vpn` exposes a small, versioned HTTP/1.1 JSON control API over a local Unix domain socket (Linux), a DACL-protected Named Pipe (Windows), and an optional TLS-encrypted remote HTTPS listener with constant-time Bearer token verification and IP CIDR allowlisting.

## Design Invariants

- **Non-destructive adoption:** With `adopt_existing = true` (the default), `walkabout-vpn` never overwrites `/etc/wireguard/<iface>.conf`, never restarts `wg0`, never regenerates server keys, and never drops active tunnels on startup.
- **Surgical config editing:** Adding, updating, pausing, or removing a peer updates only the target `[Peer]` block and writes atomically (`temp + chmod 0600 + rename`), preserving every `[Interface]` directive (`PostUp`, `PostDown`, `Address`, comments, blank lines) and every unrelated peer verbatim.
- **Live zero-drop updates:** Peer changes apply directly via `wg set <iface> peer ...` with zero shell invocation (`sh -c` is never used) and zero `wg-quick` restarts. Preshared keys are passed via short-lived `0600` temp files that are zeroed and unlinked immediately, never via CLI arguments.
- **Fail-closed security:** Interface names, 32-byte Curve25519 base64 keys, CIDRs, keepalives, and comments are strictly validated before touching `wg` or disk. Remote HTTPS verifies Bearer tokens against stored `token_sha256` in constant time and enforces optional `allowed_cidrs`.

## Quick Start

Initialize a configuration file without touching an existing `wg0.conf`:

```bash
sudo walkabout-vpn init --interface wg0 --adopt
```

Enable the optional remote HTTPS listener (generates a self-signed ECDSA P-256 certificate, private key, and one-time Bearer token):

```bash
sudo walkabout-vpn init \
  --interface wg0 \
  --adopt \
  --enable-remote \
  --listen 0.0.0.0:8443 \
  --allow-cidr 10.0.0.0/8 \
  --json
```

Inspect gateway health and diagnostics:

```bash
walkabout-vpn status --ai
walkabout-vpn doctor --ai
```

Rotate the remote Bearer token atomically:

```bash
sudo walkabout-vpn token rotate --json
```

Run the daemon directly (or via systemd / Windows Service):

```bash
sudo walkabout-vpn serve --config /etc/walkabout-vpn/config.toml
```

## Configuration (`config.toml`)

Default path:
- Linux: `/etc/walkabout-vpn/config.toml`
- Windows: `%ProgramData%\walkabout-vpn\config.toml`

```toml
interface = "wg0"
config_path = "/etc/wireguard/wg0.conf"
adopt_existing = true
unix_socket = "/run/walkabout-vpn/control.sock"

[remote]
enabled = false
listen = "0.0.0.0:8443"
tls_cert = "/etc/walkabout-vpn/tls-cert.pem"
tls_key = "/etc/walkabout-vpn/tls-key.pem"
token_sha256 = ""
allowed_cidrs = []
```

## Control API (`/v1`)

All endpoints return JSON and work identically over Unix socket (`0660`), Windows Named Pipe, and Remote HTTPS (`Authorization: Bearer <token>`):

- `GET /v1/health` - Daemon version, OS, architecture, and uptime.
- `GET /v1/status` - Interface state, public key, listen port, CIDR, peer counts, and IP forwarding flags.
- `GET /v1/peers` - Live WireGuard peers merged with config comments plus paused peer metadata.
- `POST /v1/adopt` - Read-only snapshot of live interface, parsed `wg0.conf` metadata, and all live peers.
- `POST /v1/peers` - Validate, apply live via `wg set`, and persist a peer atomically to `wg0.conf`.
- `POST /v1/peers/remove` - Remove a peer by JSON `{ "public_key": "..." }` live and from `wg0.conf`.
- `POST /v1/peers/pause` - Remove a peer from live `wg` and `wg0.conf` while saving its exact metadata in `paused-peers.json`.
- `POST /v1/peers/resume` - Re-apply a paused peer live and restore its `[Peer]` block to `wg0.conf`.
- `POST /v1/peers/sync` - Idempotently reconcile a list of desired peers (non-pruning by default).

## Building & Testing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

## License

MIT. See [LICENSE](LICENSE).
