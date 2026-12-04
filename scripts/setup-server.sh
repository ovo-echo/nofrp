#!/usr/bin/env bash
# Pre-flight checks and optional installation for a NoFRP public server.
#
#   scripts/setup-server.sh [--install] [--config FILE]
#
# The script never changes network configuration by itself: that is done by
# nofrp_server with explicit logging and a rollback path.
set -euo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
CONF=/etc/nofrp/server.conf
INSTALL=0
while [ $# -gt 0 ]; do
    case "$1" in
    --install) INSTALL=1 ;;
    --config) shift; CONF=$1 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

fail() { echo "ERROR: $*" >&2; exit 1; }
warn() { echo "WARNING: $*" >&2; }
ok() { echo "  ok: $*"; }
need() { command -v "$1" >/dev/null 2>&1 || fail "missing required tool: $1"; }

[ "$(id -u)" -eq 0 ] || fail "must run as root"
for t in ip nft ethtool openssl; do need "$t"; done
ok "required tools present (ip, nft, ethtool, openssl)"

[ -e /dev/net/tun ] || { modprobe tun 2>/dev/null || true; }
[ -e /dev/net/tun ] || warn "/dev/net/tun is missing; load the tun module or use inject_mode=raw"

if [ "$INSTALL" = 1 ]; then
    make -C "$HERE" all
    install -d /usr/local/bin /etc/nofrp /etc/nofrp/tls
    install -m 0755 "$HERE/nofrp_server" "$HERE/nofrp_client" /usr/local/bin/
    [ -f "$CONF" ] || install -m 0600 "$HERE/configs/server.example.conf" "$CONF"
    install -d /usr/lib/systemd/system
    install -m 0644 "$HERE/contrib/nofrp-server.service" \
        /usr/lib/systemd/system/nofrp-server.service
    ok "installed binaries, example configuration and systemd unit"
fi

[ -f "$CONF" ] || fail "configuration file not found: $CONF (see $HERE/configs/server.example.conf)"
chmod 600 "$CONF" 2>/dev/null || true

"$HERE/nofrp_server" --config "$CONF" --check || fail "configuration is invalid"
ok "configuration parses"

PUBLIC_IP=$(sed -n 's/^[[:space:]]*public_ip[[:space:]]*=[[:space:]]*//p' "$CONF" | head -1)
IFACE=$(sed -n 's/^[[:space:]]*iface[[:space:]]*=[[:space:]]*//p' "$CONF" | head -1)
PORT=$(sed -n 's/^[[:space:]]*listen_port[[:space:]]*=[[:space:]]*//p' "$CONF" | head -1)
CLIENTS=$(sed -n 's/^[[:space:]]*client_file[[:space:]]*=[[:space:]]*//p' "$CONF" | head -1)
CERT=$(sed -n 's/^[[:space:]]*cert_file[[:space:]]*=[[:space:]]*//p' "$CONF" | head -1)
KEY=$(sed -n 's/^[[:space:]]*key_file[[:space:]]*=[[:space:]]*//p' "$CONF" | head -1)

ip link show "$IFACE" >/dev/null 2>&1 || fail "interface $IFACE does not exist"
ip -4 addr show dev "$IFACE" | grep -q "inet ${PUBLIC_IP}/" ||
    warn "$PUBLIC_IP is not configured on $IFACE (fine behind 1:1 cloud NAT with an extra DNAT rule)"
ok "interface $IFACE exists"

[ -f "$CLIENTS" ] || fail "client file $CLIENTS is missing (create it with: id token [name])"
[ "$(stat -c %a "$CLIENTS")" -le 640 ] || warn "client file $CLIENTS should not be world readable"
ok "client file present"

if [ "${CERT:-}" ] && [ -f "$CERT" ] && [ -f "${KEY:-}" ]; then
    openssl x509 -in "$CERT" -noout >/dev/null 2>&1 || fail "invalid certificate $CERT"
    FP=$(openssl x509 -in "$CERT" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':')
    ok "TLS certificate fingerprint (pin this on the client): $FP"
else
    warn "TLS certificate not found; run scripts/gen-certs.sh or use plaintext=yes in a lab only"
fi

FORWARD=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo "?")
echo "  ip_forward = $FORWARD (nofrp_server enables it for inject_mode=tun)"
if nft list tables 2>/dev/null | grep -q "table ip nofrp"; then
    warn "an nftables table 'nofrp' already exists; run cleanup first: $HERE/scripts/cleanup.sh server"
fi
if ss -ltn 2>/dev/null | grep -q ":${PORT:-7000} "; then
    warn "TCP port ${PORT:-7000} is already in use"
fi

cat <<EOF

Next steps:
  1. create client credentials:  echo "1 \$(openssl rand -hex 32) client1" >> $CLIENTS
  2. start the service:          nofrp_server --config $CONF
     or:                         systemctl enable --now nofrp-server
  3. verify:                     ss -ltn | grep ${PORT:-7000}
  4. remove all changes:         scripts/cleanup.sh server --config $CONF
EOF
