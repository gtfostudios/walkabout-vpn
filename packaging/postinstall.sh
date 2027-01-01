#!/bin/sh
set -e

VPN_USER="walkabout-vpn"
VPN_GROUP="walkabout-vpn"
CONF_DIR="/etc/walkabout-vpn"
STATE_DIR="/var/lib/walkabout-vpn"
WG_DIR="/etc/wireguard"

# 1. Create dedicated unprivileged system group and user if missing
if ! getent group "${VPN_GROUP}" >/dev/null 2>&1; then
  groupadd --system "${VPN_GROUP}" || true
fi

if ! id -u "${VPN_USER}" >/dev/null 2>&1; then
  NOLOGIN="/usr/sbin/nologin"
  [ -x "${NOLOGIN}" ] || NOLOGIN="/sbin/nologin"
  useradd --system --gid "${VPN_GROUP}" --no-create-home --shell "${NOLOGIN}" "${VPN_USER}" || true
fi

# 2. Ensure configuration and state directories exist with least-privilege permissions
install -d -m 0750 -o root -g "${VPN_GROUP}" "${CONF_DIR}"
install -d -m 0750 -o "${VPN_USER}" -g "${VPN_USER}" "${STATE_DIR}"

# Ensure existing root-written config and TLS files are readable by the service user (preserving 0600 mode)
for conf_file in "${CONF_DIR}/config.toml" "${CONF_DIR}/tls-key.pem" "${CONF_DIR}/tls-cert.pem"; do
  if [ -f "${conf_file}" ]; then
    chown "${VPN_USER}:${VPN_GROUP}" "${conf_file}" || true
  fi
done

# 3. Grant local Walkabout PHP-FPM user access to /run/walkabout-vpn/control.sock without root
if id -u walkabout >/dev/null 2>&1; then
  if ! id -nG walkabout 2>/dev/null | tr ' ' '\n' | grep -qx "${VPN_GROUP}"; then
    usermod -aG "${VPN_GROUP}" walkabout || true
  fi
fi

# 4. Grant non-destructive ACL access to existing /etc/wireguard directory and configs.
# NEVER modifies file contents, overwrites configs, or restarts any WireGuard tunnel.
if [ -d "${WG_DIR}" ]; then
  if command -v setfacl >/dev/null 2>&1; then
    setfacl -m "g:${VPN_GROUP}:rwx" "${WG_DIR}" || true
    for wg_conf in "${WG_DIR}"/*.conf; do
      [ -f "${wg_conf}" ] || continue
      setfacl -m "g:${VPN_GROUP}:rw" "${wg_conf}" || true
    done
  else
    echo "NOTE: 'setfacl' (acl package) is not installed; skipping automatic ACL grant on ${WG_DIR}."
    echo "      Install 'acl' and run:"
    echo "        sudo setfacl -m g:${VPN_GROUP}:rwx ${WG_DIR}"
    echo "        sudo setfacl -m g:${VPN_GROUP}:rw ${WG_DIR}/wg0.conf"
  fi
fi

# 5. Reload systemd units; restart if already configured and active or recovering from a failed/restarting state
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  if [ -f "${CONF_DIR}/config.toml" ]; then
    if systemctl is-active --quiet walkabout-vpn.service 2>/dev/null; then
      systemctl try-restart walkabout-vpn.service || true
    elif systemctl is-enabled --quiet walkabout-vpn.service 2>/dev/null; then
      svc_state="$(systemctl show -p ActiveState --value walkabout-vpn.service 2>/dev/null || true)"
      if [ "${svc_state}" = "failed" ] || [ "${svc_state}" = "activating" ]; then
        systemctl reset-failed walkabout-vpn.service 2>/dev/null || true
        systemctl restart walkabout-vpn.service || true
      fi
    fi
  fi
fi

# 6. Print clean next steps for initial setup
if [ ! -f "${CONF_DIR}/config.toml" ]; then
  cat <<'EOF'
walkabout-vpn installed. Next steps:
  1. Initialize configuration (non-destructively adopts an existing WireGuard interface):
       sudo walkabout-vpn init --adopt --interface wg0
     (Add --enable-remote --listen 0.0.0.0:8443 to enable authenticated HTTPS control.)
  2. Enable and start the daemon:
       sudo systemctl enable --now walkabout-vpn
  3. Verify health:
       walkabout-vpn doctor
EOF
fi
