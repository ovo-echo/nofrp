#!/usr/bin/env bash
# Remove the network state left by a NoFRP server and/or client.
#
#   scripts/cleanup.sh [server|client|both] [--config FILE] [--dry-run]
#
# This is the recovery path for an abnormal exit (SIGKILL, power loss).  It
# only removes objects owned by NoFRP: the nftables table, the TUN devices,
# the sysctls recorded in the state files and the business namespace.
set -euo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
WHAT=${1:-both}
[ $# -gt 0 ] && shift
CONF=""
DRY=""
while [ $# -gt 0 ]; do
    case "$1" in
    --config) shift; CONF=$1 ;;
    --dry-run) DRY="--dry-run" ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 1; }

case "$WHAT" in
server)
    CONF=${CONF:-/etc/nofrp/server.conf}
    [ -f "$CONF" ] || { echo "no server config at $CONF" >&2; exit 1; }
    "$HERE/nofrp_server" --config "$CONF" --cleanup $DRY
    ;;
client)
    CONF=${CONF:-/etc/nofrp/client.conf}
    [ -f "$CONF" ] || { echo "no client config at $CONF" >&2; exit 1; }
    "$HERE/nofrp_client" --config "$CONF" --cleanup $DRY
    ;;
both)
    "$HERE/nofrp_server" --config "${CONF:-/etc/nofrp/server.conf}" --cleanup $DRY || true
    "$HERE/nofrp_client" --config "${CONF:-/etc/nofrp/client.conf}" --cleanup $DRY || true
    ;;
*)
    echo "usage: $0 [server|client|both] [--config FILE] [--dry-run]" >&2
    exit 2
    ;;
esac
