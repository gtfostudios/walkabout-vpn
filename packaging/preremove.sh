#!/bin/sh
set -e

# Stop and disable walkabout-vpn.service on package removal only (skip on upgrades).
# Debian passes "remove" on uninstall ("upgrade" on upgrade); RPM passes "0" ("1" on upgrade).
# NEVER deletes /etc/wireguard/*, /etc/walkabout-vpn/config.toml, or touches live WireGuard tunnels.
if [ "${1:-}" = "remove" ] || [ "${1:-}" = "0" ]; then
  if [ -d /run/systemd/system ]; then
    systemctl stop walkabout-vpn.service 2>/dev/null || true
    systemctl disable walkabout-vpn.service 2>/dev/null || true
  fi
fi
