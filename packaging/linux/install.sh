#!/usr/bin/env bash
# Latticeway Gateway - Linux installer (systemd distributions: RHEL/Rocky/Alma 8+, Ubuntu 22.04+, Debian 12+, SLES 15+).
#
#   sudo ./install.sh --name gw-1.bank.example --public-addr gw-1.bank.example:7443 [--listen 0.0.0.0:7443]
#
# Installs /opt/latticeway/lwgateway, creates the `lwgateway` system user, initialises
# /var/lib/latticeway/gw (first install only), stores the key passphrase in
# /etc/latticeway/gateway.env (root-only), installs and starts the systemd service.
# Re-running it upgrades the binary and migrates the configuration (a backup copy is kept).
set -euo pipefail

NAME=""; PUBLIC=""; LISTEN="0.0.0.0:7443"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --name) NAME="$2"; shift 2;;
    --public-addr) PUBLIC="$2"; shift 2;;
    --listen) LISTEN="$2"; shift 2;;
    -h|--help) sed -n '2,10p' "$0"; exit 0;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="$HERE/lwgateway"
[[ -x "$BIN" ]] || { echo "lwgateway binary not found next to install.sh" >&2; exit 1; }

DATA=/var/lib/latticeway/gw
CFG="$DATA/server.toml"

id lwgateway >/dev/null 2>&1 || useradd --system --home-dir /var/lib/latticeway --shell /usr/sbin/nologin lwgateway
install -d -m 0755 /opt/latticeway
install -d -m 0750 -o lwgateway -g lwgateway /var/lib/latticeway
install -d -m 0700 /etc/latticeway

UPGRADE=0
if systemctl is-active --quiet lwgateway 2>/dev/null; then UPGRADE=1; systemctl stop lwgateway; fi
install -m 0755 "$BIN" /opt/latticeway/lwgateway
[[ -f "$HERE/README-LINUX.md" ]] && install -m 0644 "$HERE/README-LINUX.md" /opt/latticeway/README-LINUX.md

if [[ ! -f /etc/latticeway/gateway.env ]]; then
  read -r -s -p "Gateway key passphrase (min 12 characters): " PASS; echo
  read -r -s -p "Repeat it: " PASS2; echo
  [[ "$PASS" == "$PASS2" ]] || { echo "passphrases differ" >&2; exit 1; }
  [[ ${#PASS} -ge 12 ]] || { echo "passphrase too short" >&2; exit 1; }
  umask 077; printf 'ZT_KEY_PASSPHRASE=%s\n' "$PASS" > /etc/latticeway/gateway.env; unset PASS PASS2
fi

if [[ ! -f "$CFG" ]]; then
  [[ -n "$NAME" && -n "$PUBLIC" ]] || { echo "first install: --name and --public-addr are required" >&2; exit 2; }
  set -a; . /etc/latticeway/gateway.env; set +a
  sudo -E -u lwgateway /opt/latticeway/lwgateway init --dir "$DATA" --name "$NAME" --listen "$LISTEN" --public-addr "$PUBLIC"
  unset ZT_KEY_PASSPHRASE
else
  echo "Existing gateway found in $DATA; migrating its configuration to this version."
  sudo -u lwgateway /opt/latticeway/lwgateway migrate-config --config "$CFG"
fi

install -m 0644 "$HERE/lwgateway.service" /etc/systemd/system/lwgateway.service
systemctl daemon-reload
systemctl enable --now lwgateway
sleep 2
set -a; . /etc/latticeway/gateway.env; set +a
sudo -E -u lwgateway /opt/latticeway/lwgateway health --config "$CFG" || true
unset ZT_KEY_PASSPHRASE

PORT="${LISTEN##*:}"
echo
echo "Done$([[ $UPGRADE -eq 1 ]] && echo ' (upgraded)'). Allow UDP $PORT inbound, for example:"
echo "  firewalld: firewall-cmd --permanent --add-port=$PORT/udp && firewall-cmd --reload"
echo "  ufw:       ufw allow $PORT/udp"
echo "Logs: $DATA/gateway.log (rotated) and journalctl -u lwgateway"
echo "Enroll devices: sudo -u lwgateway /opt/latticeway/lwgateway approve --config $CFG --request <req.json> --services ztop,voquic --out <capsule.json>"
