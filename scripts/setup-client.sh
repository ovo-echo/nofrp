#!/usr/bin/env bash
# Pre-flight checks and optional installation for a NoFRP client.
#
#   scripts/setup-client.sh [--install] [--config FILE]
set -euo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
CONF=/etc/nofrp/client.conf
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
for t in ip openssl; do need "$t"; done
ok "required tools present (ip, openssl)"

[ -e /dev/net/tun ] || { modprobe tun 2>/dev/null || true; }
[ -e /dev/net/tun ] || fail "/dev/net/tun is missing"
ok "TUN device node present"

if [ "$INSTALL" = 1 ]; then
    make -C "$HERE" all
    install -d /usr/local/bin /etc/nofrp
    install -m 0755 "$HERE/nofrp_server" "$HERE/nofrp_client" /usr/local/bin/
    [ -f "$CONF" ] || install -m 0600 "$HERE/configs/client.example.conf" "$CONF"
    install -d /usr/lib/systemd/system
    install -m 0644 "$HERE/contrib/nofrp-client.service" \
        /usr/lib/systemd/system/nofrp-client.service
    ok "installed binaries, example configuration and systemd unit"
fi

[ -f "$CONF" ] || fail "configuration file not found: $CONF"
chmod 600 "$CONF" 2>/dev/null || true
"$HERE/nofrp_client" --config "$CONF" --check || fail "configuration is invalid"
ok "configuration parses"

NETNS_DIR=$(sed -n 's/^[[:space:]]*netns_dir[[:space:]]*=[[:space:]]*//p' "$CONF" | head -1)
NETNS_DIR=${NETNS_DIR:-/run/netns}
mkdir -p "$NETNS_DIR"
[ -w "$NETNS_DIR" ] || fail "$NETNS_DIR is not writable"
ok "$NETNS_DIR is writable"

# A private network namespace needs CAP_SYS_ADMIN; fail early with a clear
# message instead of a partial setup.
if ! unshare -n true 2>/dev/null; then
    warn "cannot create network namespaces (make sure CAP_SYS_ADMIN is available)"
else
    ok "network namespaces are available"
fi

PUBLIC_IP=$(sed -n 's/^[[:space:]]*public_ip[[:space:]]*=[[:space:]]*//p' "$CONF" | head -1)
cat <<EOF

Next steps:
  1. start the client:   nofrp_client --config $CONF
     or:                 systemctl enable --now nofrp-client
  2. run applications inside the business namespace:
         nofrp_client exec --config $CONF -- /usr/sbin/sshd -D
  3. verify:             nofrp_client exec --config $CONF -- ip addr show
  4. remove all changes: scripts/cleanup.sh client --config $CONF
EOF
