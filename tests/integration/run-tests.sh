#!/usr/bin/env bash
# NoFRP integration test suite.
#
# Builds a four node Linux test network entirely inside a private user +
# network namespace (visitor, internet bridge, public server, NAT gateway,
# private client), starts the real binaries and exercises the data path.
#
#   bash tests/integration/run-tests.sh [--keep]
#
# Requires: root (or a user namespace with CAP_NET_ADMIN), ip, nft, openssl,
# python3, tcpdump, ethtool and a TUN device node.  The script never touches
# the host network configuration outside its own namespaces.
set -uo pipefail

PROJ=$(cd "$(dirname "$0")/../.." && pwd)
RUN=${RUN_DIR:-$PROJ/run/integration}
RESULTS=$PROJ/tests/results
KEEP_ENV=0
[ "${1:-}" = "--keep" ] && KEEP_ENV=1
mkdir -p "$RESULTS" "$RUN"

if [ "${NOFRP_TEST_INNER:-}" != "1" ]; then
    rm -rf "$RUN"
    mkdir -p "$RUN"
    TUN_DEV=""
    if [ -c /dev/net/tun ]; then
        if python3 - "$RUN" <<'PY' 2>/dev/null
import fcntl, os, struct, sys
fd = os.open("/dev/net/tun", os.O_RDWR)
try:
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH", b"nofrptst0", 0x1001))
finally:
    os.close(fd)
PY
        then
            TUN_DEV=/dev/net/tun
        fi
    fi
    if [ -z "$TUN_DEV" ]; then
        mkdir -p "$RUN/dev"
        mount -t tmpfs -o dev,mode=755,size=1m tmpfs "$RUN/dev" || {
            echo "cannot mount the private /dev (need CAP_SYS_ADMIN)" >&2; exit 1; }
        mkdir -p "$RUN/dev/net"
        mknod "$RUN/dev/net/tun" c 10 200 || exit 1
        chmod 666 "$RUN/dev/net/tun"
        TUN_DEV="$RUN/dev/net/tun"
    fi
    export NOFRP_TEST_INNER=1 TUN_DEV RUN
    exec unshare -Urnm --fork env NOFRP_TEST_INNER=1 TUN_DEV="$TUN_DEV" RUN="$RUN" \
        KEEP_ENV="$KEEP_ENV" bash "$0" "$@"
fi

# --------------------------------------------------------------------- inner
TUN_DEV=${TUN_DEV:?}
source "$PROJ/tests/integration/lib.sh"
if [ ! -x "$PROJ/tests/integration/tools/bench" ]; then
    make -C "$PROJ" tests/integration/tools/bench >/dev/null || {
        echo "cannot build the benchmark tool" >&2; exit 1; }
fi

PUBLIC_IP=198.51.100.1
VISITOR_IP=198.51.100.10
NAT_WAN_IP=198.51.100.20
CARRIER_PORT=7000

cleanup_all() {
    set +e
    stop_echo 7000; stop_echo 8080
    stop_client; stop_server
    for n in srv vis nat cli int; do
        umount "/run/netns/$n" 2>/dev/null
        rm -f "/run/netns/$n"
    done
}
trap cleanup_all EXIT

if ! touch /run/.nofrp_writable 2>/dev/null; then
    mount -t tmpfs tmpfs /run >/dev/null 2>&1
fi
mkdir -p /run/netns

mkns() {
    local name=$1
    unshare -n sleep 3600 &
    local pid=$!
    touch "/run/netns/$name"
    mount --bind "/proc/$pid/ns/net" "/run/netns/$name" || return 1
}

if ! mkns int || ! mkns srv || ! mkns vis || ! mkns nat || ! mkns cli; then
    echo "cannot create the test network namespaces" >&2
    exit 1
fi

say "building test topology"
ip -n int link add br0 type bridge
ip -n int link set br0 up
for n in int srv vis nat cli; do nsrun "$n" ip link set lo up; done

ip -n srv link add eth0 type veth peer name p-srv
ip -n srv link set p-srv netns int
ip -n int link set p-srv master br0 up
ip -n srv link set eth0 up
ip -n srv addr add "$PUBLIC_IP/24" dev eth0

ip -n vis link add eth0 type veth peer name p-vis
ip -n vis link set p-vis netns int
ip -n int link set p-vis master br0 up
ip -n vis link set eth0 up
ip -n vis addr add "$VISITOR_IP/24" dev eth0

ip -n nat link add wan0 type veth peer name p-nat
ip -n nat link set p-nat netns int
ip -n int link set p-nat master br0 up
ip -n nat link add lan0 type veth peer name p-cli
ip -n nat link set p-cli netns cli
ip -n cli link set p-cli name eth0
ip -n nat link set wan0 up
ip -n nat addr add "$NAT_WAN_IP/24" dev wan0
ip -n nat link set lan0 up
ip -n nat addr add 10.10.0.1/24 dev lan0
ip -n cli link set eth0 up
ip -n cli addr add 10.10.0.2/24 dev eth0
ip -n cli route add default via 10.10.0.1

nsrun nat sysctl -qw net.ipv4.ip_forward=1
nsrun nat nft add table ip nat
nsrun nat nft add chain ip nat postrouting '{ type nat hook postrouting priority 100; }'
nsrun nat nft add rule ip nat postrouting ip saddr 10.10.0.0/24 oifname wan0 masquerade

if ! nsrun cli ping -c1 -W2 "$PUBLIC_IP" >/dev/null 2>&1; then
    echo "test topology is broken: client cannot reach the server" >&2
    exit 1
fi
if ! nsrun vis ping -c1 -W2 "$PUBLIC_IP" >/dev/null 2>&1; then
    echo "test topology is broken: visitor cannot reach the server" >&2
    exit 1
fi

say "generating certificates and configuration"
mkdir -p "$RUN/certs"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=nofrp-test" \
    -keyout "$RUN/certs/server.key" -out "$RUN/certs/server.crt" >/dev/null 2>&1 || exit 1
FP=$(openssl x509 -in "$RUN/certs/server.crt" -noout -fingerprint -sha256 |
    cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
TOKEN=$(openssl rand -hex 32)
printf '1 %s testclient\n' "$TOKEN" >"$RUN/clients.conf"
chmod 600 "$RUN/clients.conf"

cat >"$RUN/server.conf" <<EOF
listen_addr = $PUBLIC_IP
listen_port = $CARRIER_PORT
public_ip = $PUBLIC_IP
iface = eth0
inject_mode = tun
tun_name = nofrp-srv0
tun_dev = $TUN_DEV
mtu = 1500
max_frame = 1600
queue_num = 0
table_name = nofrp
manage_ports = 22
client_file = $RUN/clients.conf
cert_file = $RUN/certs/server.crt
key_file = $RUN/certs/server.key
heartbeat_ms = 1000
timeout_ms = 3000
knock = yes
pinhole_ms = 15000
state_file = $RUN/server.state
runtime_dir = $RUN
log_level = debug
EOF

cat >"$RUN/client.conf" <<EOF
server_host = $PUBLIC_IP
server_port = $CARRIER_PORT
public_ip = $PUBLIC_IP
client_id = 1
token = $TOKEN
tun_name = nofrp0
tun_dev = $TUN_DEV
netns = nofrp-biz
netns_dir = /run/netns
create_netns = yes
keep_netns = no
mtu = 1400
max_frame = 1600
tls_fingerprint = $FP
heartbeat_ms = 1000
timeout_ms = 3000
reconnect_min_ms = 500
reconnect_max_ms = 4000
state_file = $RUN/client.state
log_level = debug
EOF

say "test: --check-env runtime environment checks"
out=$(nsrun srv "$PROJ/nofrp_server" --config "$RUN/server.conf" --check-env 2>&1); rc=$?
if [ $rc -eq 0 ]; then pass "server --check-env reports a usable environment"; else fail "server --check-env failed"; fi
info "$(echo "$out" | tail -3 | tr '\n' ' ')"
out=$(nsrun cli "$PROJ/nofrp_client" --config "$RUN/client.conf" --check-env 2>&1); rc=$?
if [ $rc -eq 0 ]; then pass "client --check-env reports a usable environment"; else fail "client --check-env failed"; fi
info "$(echo "$out" | tail -3 | tr '\n' ' ')"

say "test: client retries while the server is unavailable"
: >"$RUN/server.log"
: >"$RUN/client.log"
start_client
sleep 2.5
if kill -0 "$(client_pid)" 2>/dev/null &&
    grep -qE "connect .* failed|Connection refused" "$RUN/client.log"; then
    pass "client keeps retrying when the server is not running"
else
    fail "client did not handle a cold start without a server"
fi

say "starting NoFRP server"
start_server
if ! wait_for 10 grep -q "ready:" "$RUN/server.log"; then
    echo "server failed to start" >&2
    tail -30 "$RUN/server.log" >&2
    exit 1
fi
if ! wait_tunnel; then
    echo "tunnel failed to come up" >&2
    tail -30 "$RUN/server.log" >&2
    tail -30 "$RUN/client.log" >&2
    exit 1
fi
pass "tunnel established after the server became available"
if nsrun cli ping -c 1 -W 2 10.10.0.1 >/dev/null 2>&1; then
    pass "client host namespace keeps its normal network connectivity"
else
    fail "client host namespace lost normal network connectivity"
fi
start_echo 7000
start_echo 8080
sleep 0.5

say "test: TCP echo through the tunnel on the carrier port ($CARRIER_PORT)"
out=$(tcp_ok 7000 "tcp-same-port-test" 2>&1); rc=$?
if [ $rc -eq 0 ]; then
    pass "TCP business traffic on the carrier port works"
    info "$out"
else
    fail "TCP business traffic on the carrier port failed"
    info "$out"
fi
if echo_peer_seen 7000 "$VISITOR_IP"; then
    pass "client application sees the real visitor source address $VISITOR_IP"
else
    fail "client application did not see the visitor source address"
    tail -5 "$RUN/echo-7000.log"
fi

say "test: TCP echo on an ordinary port"
out=$(tcp_ok 8080 "tcp-ordinary" 2>&1); rc=$?
if [ $rc -eq 0 ]; then pass "TCP forwarding on port 8080 works"; info "$out";
else fail "TCP forwarding on port 8080 failed"; info "$out"; fi

say "test: UDP echo on the carrier port and on port 8080"
out=$(udp_ok 7000 "udp-same-port" 2>&1); rc=$?
if [ $rc -eq 0 ]; then pass "UDP business traffic on the carrier port works"; info "$out";
else fail "UDP business traffic on the carrier port failed"; info "$out"; fi
out=$(udp_ok 8080 "udp-ordinary" 2>&1); rc=$?
if [ $rc -eq 0 ]; then pass "UDP forwarding on port 8080 works"; info "$out";
else fail "UDP forwarding on port 8080 failed"; info "$out"; fi

say "test: ICMP echo"
out=$(icmp_ok "icmp-echo-test" 2>&1); rc=$?
if [ $rc -eq 0 ]; then pass "ICMP echo request/reply is forwarded transparently"; info "$out";
else fail "ICMP echo failed"; info "$out"; fi

say "test: ICMP error propagation (closed UDP port)"
out=$(probe udp_closed 0 7001 2>&1); rc=$?
if [ $rc -eq 0 ]; then pass "ICMP port unreachable is delivered to the visitor"; info "$out";
else fail "ICMP port unreachable was not delivered"; info "$out"; fi

say "test: fragmented UDP datagram (non-first fragments)"
out=$(probe udp "$PUBLIC_IP" 8080 --payload frag --size 3000 2>&1); rc=$?
if [ $rc -eq 0 ]; then pass "3000 byte UDP datagram (fragmented) round-trips"; info "$out";
else fail "fragmented UDP datagram failed"; info "$out"; fi

say "test: generic IPv4 protocol 253"
nsrun cli "$PROJ/nofrp_client" exec --config "$RUN/client.conf" -- \
    python3 "$PROJ/tests/integration/tools/raw_proto.py" sink >"$RUN/raw253.log" 2>&1 &
RAWSINK=$!
wait_for 5 grep -q "raw253 sink ready" "$RUN/raw253.log"
out=$(nsrun vis timeout 10 python3 "$PROJ/tests/integration/tools/raw_proto.py" send \
    "$PUBLIC_IP" "generic-protocol-payload" 2>&1); rc=$?
kill "$RAWSINK" 2>/dev/null
if [ $rc -eq 0 ]; then pass "IPv4 protocol 253 is forwarded independent of TCP/UDP"; info "$out";
else fail "protocol 253 forwarding failed"; info "$out"; tail -5 "$RUN/raw253.log"; fi

say "test: concurrent TCP connections"
CONC_OK=0
PIDS=""
for i in $(seq 1 8); do
    ( tcp_ok 7000 "concurrent-$i" >/dev/null 2>&1 && echo ok >>"$RUN/conc.count" ) &
    PIDS="$PIDS $!"
done
for p in $PIDS; do wait "$p"; done
CONC_OK=$(wc -l <"$RUN/conc.count" 2>/dev/null || echo 0)
rm -f "$RUN/conc.count"
if [ "${CONC_OK:-0}" -eq 8 ]; then
    pass "8 concurrent TCP connections forwarded"
else
    fail "only $CONC_OK/8 concurrent TCP connections succeeded"
fi

say "test: carrier port sharing"
CARRIER_EST=$(nsrun srv ss -tn state established '( sport = :'"$CARRIER_PORT"' )' 2>/dev/null | wc -l)
if [ "$CARRIER_EST" -ge 1 ]; then
    pass "carrier TCP connection is established on port $CARRIER_PORT while business traffic uses the same port"
else
    fail "carrier connection not found on port $CARRIER_PORT"
fi


tunnel_count() { grep -c "tunnel up" "$RUN/client.log" 2>/dev/null || echo 0; }
wait_new_tunnel() {
    local want=$(( $(tunnel_count) + 1 ))
    wait_for 30 bash -c "[ \$(grep -c 'tunnel up' '$RUN/client.log' 2>/dev/null || echo 0) -ge $want ]"
}

say "test: unauthorised client cannot take over the tunnel"
sed -e "s/^token = .*/token = $(printf '00%.0s' $(seq 1 32))/" \
    -e "s/^netns = .*/netns = nofrp-evil/" \
    -e "s/^tun_name = .*/tun_name = nofrp-evil0/" \
    -e "s|^state_file = .*|state_file = $RUN/evil.state|" \
    "$RUN/client.conf" >"$RUN/evil.conf"
: >"$RUN/evil.log"
nsrun vis "$PROJ/nofrp_client" --config "$RUN/evil.conf" >>"$RUN/evil.log" 2>&1 &
EVIL=$!
sleep 6
if ! grep -q "tunnel up" "$RUN/evil.log"; then
    pass "client with an invalid token never established a tunnel"
else
    fail "client with an invalid token established a tunnel"
fi
if tcp_ok 8080 "legit-after-evil" >/dev/null 2>&1; then
    pass "legitimate tunnel is unaffected by the unauthorised client"
else
    fail "legitimate tunnel broke while the unauthorised client was running"
fi
kill "$EVIL" 2>/dev/null; sleep 0.5; kill -9 "$EVIL" 2>/dev/null
"$PROJ/nofrp_client" --cleanup --config "$RUN/evil.conf" >/dev/null 2>&1

say "test: protocol level negative cases (independent client)"
stop_echo 7000
stop_echo 8080
stop_client
sleep 0.5
PROTO_ARGS=(--host "$PUBLIC_IP" --port "$CARRIER_PORT" --client-id 1 --token "$TOKEN"
            --fingerprint "$FP" --public-ip "$PUBLIC_IP")
for mode in badmagic oversize badauth; do
    out=$(nsrun vis timeout 20 python3 "$PROJ/tests/integration/tools/proto_client.py" \
        "$mode" "${PROTO_ARGS[@]}" 2>&1); rc=$?
    if [ $rc -eq 0 ]; then pass "protocol negative case '$mode' handled correctly"; info "$out";
    else fail "protocol negative case '$mode' failed"; info "$out"; fi
done
out=$(nsrun vis timeout 20 python3 "$PROJ/tests/integration/tools/proto_client.py" \
    spoof "${PROTO_ARGS[@]}" 2>&1); rc=$?
if [ $rc -eq 0 ]; then pass "spoofed client source address is rejected without killing the session"; info "$out";
else fail "spoofed source address test failed"; info "$out"; fi
if grep -q "tried to inject source 8.8.8.8" "$RUN/server.log"; then
    pass "server logged and dropped the spoofed source address"
else
    fail "server did not log the spoofed source address"
fi
start_client
if wait_new_tunnel; then pass "legitimate client reconnected after the protocol tests";
else fail "legitimate client did not reconnect"; fi
start_echo 7000
start_echo 8080
sleep 0.5

say "test: client crash (SIGKILL) and automatic recovery"
before=$(tunnel_count)
pid=$(client_pid); kill -9 "$pid" 2>/dev/null; sleep 0.6
if [ -f "$RUN/client.state" ]; then
    pass "state file survives a SIGKILL (crash recovery information)"
else
    fail "state file missing after SIGKILL"
fi
start_client
if wait_for 30 bash -c "[ \$(grep -c 'tunnel up' '$RUN/client.log' 2>/dev/null || echo 0) -gt $before ]"; then
    pass "client recovered automatically after SIGKILL"
else
    fail "client did not recover after SIGKILL"
fi
stop_echo 7000; stop_echo 8080
start_echo 7000; start_echo 8080; sleep 0.4
if tcp_ok 8080 "post-crash" >/dev/null 2>&1; then pass "business traffic works after crash recovery";
else fail "business traffic broken after crash recovery"; fi

say "test: manual cleanup after an abnormal exit"
pid=$(client_pid); kill -9 "$pid" 2>/dev/null || true
sleep 0.3
if nsrun cli true 2>/dev/null; then :; fi
if [ -e /run/netns/nofrp-biz ]; then
    if "$PROJ/nofrp_client" --cleanup --config "$RUN/client.conf" >"$RUN/cleanup.log" 2>&1 &&
        [ ! -e /run/netns/nofrp-biz ]; then
        pass "nofrp_client --cleanup removed the stale business namespace"
    else
        fail "nofrp_client --cleanup did not remove the stale namespace"
        tail -5 "$RUN/cleanup.log"
    fi
else
    skip "business namespace was already gone"
fi
stop_echo 7000; stop_echo 8080
start_client
if wait_new_tunnel; then pass "client restarted after cleanup"; else fail "client failed to restart after cleanup"; fi
start_echo 7000
start_echo 8080
sleep 0.5

say "test: NAT public address change"
before=$(tunnel_count)
ip -n nat addr del "$NAT_WAN_IP/24" dev wan0
ip -n nat addr add 198.51.100.21/24 dev wan0
if wait_for 30 bash -c "[ \$(grep -c 'tunnel up' '$RUN/client.log' 2>/dev/null || echo 0) -gt $before ]"; then
    pass "tunnel recovered after the NAT source address changed"
else
    fail "tunnel did not recover after the NAT source address changed"
fi
if tcp_ok 8080 "after-nat-change" >/dev/null 2>&1; then
    pass "business traffic works after the NAT address change"
else
    fail "business traffic broken after the NAT address change"
fi

say "test: no business traffic leak while the tunnel is down"
stop_server
sleep 1.5
if ! nsrun srv nft list tables 2>/dev/null | grep -q "table ip nofrp"; then
    pass "server removed its nftables table on graceful exit"
else
    fail "server left its nftables table behind on graceful exit"
fi
if ! nsrun srv ip link show nofrp-srv0 >/dev/null 2>&1; then
    pass "server removed its injection TUN on graceful exit"
else
    fail "server left its injection TUN behind on graceful exit"
fi
fwd_after=$(nsrun srv sysctl -n net.ipv4.ip_forward 2>/dev/null || echo unknown)
if [ "$fwd_after" = "0" ]; then
    pass "server restored net.ipv4.ip_forward to its original value"
else
    fail "server did not restore net.ipv4.ip_forward (value: $fwd_after)"
fi
nsrun cli timeout 4 tcpdump -lni eth0 -c 8 'dst 192.0.2.77' \
    >"$RUN/leak.log" 2>&1 &
LEAKPID=$!
sleep 0.5
nsrun cli "$PROJ/nofrp_client" exec --config "$RUN/client.conf" -- \
    ping -c 3 -W 1 192.0.2.77 >/dev/null 2>&1 || true
wait "$LEAKPID" 2>/dev/null || true
if grep -q "IP " "$RUN/leak.log"; then
    fail "business packets towards 192.0.2.77 leaked to the home network"
    head -5 "$RUN/leak.log"
else
    pass "no business traffic left the client while the tunnel was down"
fi
if nsrun cli "$PROJ/nofrp_client" exec --config "$RUN/client.conf" -- \
    ip route get 192.0.2.77 2>/dev/null | grep -q "dev nofrp0"; then
    pass "the business namespace routes external traffic only through the TUN"
else
    fail "the business namespace has an unexpected external route"
fi
start_server
if wait_for 15 grep -q "ready:" "$RUN/server.log"; then
    if wait_for 30 bash -c "grep -q 'tunnel up' '$RUN/client.log'"; then
        pass "client reconnected after the server came back"
    else
        fail "client did not reconnect after the server restarted"
    fi
else
    fail "server failed to restart"
fi
if tcp_ok 8080 "after-restart" >/dev/null 2>&1; then pass "business traffic works after server restart";
else fail "business traffic broken after server restart"; fi


say "test: raw socket injection mode (server --inject raw)"
stop_server
sed -i 's/^inject_mode.*/inject_mode = raw/' "$RUN/server.conf"
start_server
if wait_for 10 grep -q "ready:" "$RUN/server.log" && wait_new_tunnel; then
    out=$(tcp_ok 8080 "raw-mode-tcp" 2>&1)
    if [ $? -eq 0 ]; then pass "raw injection: TCP forwarding works"; info "$out";
    else fail "raw injection: TCP forwarding failed"; info "$out"; fi
    out=$(udp_ok 7000 "raw-mode-udp" 2>&1)
    if [ $? -eq 0 ]; then pass "raw injection: UDP forwarding works"; info "$out";
    else fail "raw injection: UDP forwarding failed"; info "$out"; fi
    out=$(icmp_ok "raw-mode-icmp" 2>&1)
    if [ $? -eq 0 ]; then pass "raw injection: ICMP works"; info "$out";
    else fail "raw injection: ICMP failed"; info "$out"; fi
else
    fail "raw injection: server did not start or the client did not reconnect"
fi
stop_server
sed -i 's/^inject_mode.*/inject_mode = tun/' "$RUN/server.conf"
start_server
wait_for 10 grep -q "ready:" "$RUN/server.log"
if ! wait_new_tunnel; then fail "client did not reconnect after restoring tun mode"; fi

say "test: plaintext experimental carrier mode"
stop_echo 7000
stop_echo 8080
stop_client
stop_server
sed -i 's/^plaintext.*/plaintext = yes/' "$RUN/server.conf" 2>/dev/null
grep -q '^plaintext' "$RUN/server.conf" || echo 'plaintext = yes' >>"$RUN/server.conf"
grep -q '^plaintext' "$RUN/client.conf" || echo 'plaintext = yes' >>"$RUN/client.conf"
start_server
wait_for 10 grep -q "ready:" "$RUN/server.log"
start_client
if wait_new_tunnel; then
    start_echo 7000
    start_echo 8080
    sleep 0.5
    out=$(tcp_ok 8080 "plaintext-mode" 2>&1)
    if [ $? -eq 0 ]; then pass "explicit plaintext mode forwards traffic"; info "$out";
    else fail "plaintext mode does not forward traffic"; info "$out"; fi
    if grep -q "PLAINTEXT carrier mode enabled" "$RUN/server.log" &&
        grep -q "PLAINTEXT carrier mode enabled" "$RUN/client.log"; then
        pass "plaintext mode is announced with a security warning"
    else
        fail "plaintext mode did not log a warning"
    fi
else
    fail "tunnel did not come up in plaintext mode"
fi
sed -i '/^plaintext = yes$/d' "$RUN/server.conf" "$RUN/client.conf"
stop_echo 7000
stop_echo 8080
stop_client
stop_server
start_server
wait_for 10 grep -q "ready:" "$RUN/server.log"
start_client
wait_new_tunnel
start_echo 7000
start_echo 8080
sleep 0.5

say "benchmark: TCP round trip latency"
out=$(nsrun vis timeout 120 "$PROJ/tests/integration/tools/bench" tcp_rr \
    "$PUBLIC_IP" 7000 2000 2>&1)
if echo "$out" | grep -q "RESULT"; then pass "TCP request/response latency: $(echo "$out" | grep RESULT)"; else fail "latency benchmark failed: $out"; fi

say "benchmark: TCP throughput"
: >"$RUN/bench_sink.log"
nsrun cli "$PROJ/nofrp_client" exec --config "$RUN/client.conf" -- \
    "$PROJ/tests/integration/tools/bench" tcp_sink 9000 >"$RUN/bench_sink.log" 2>&1 &
BSINK=$!
wait_for 5 grep -q READY "$RUN/bench_sink.log"
SRV_PID=$(server_pid); CLI_PID=$(client_pid)
srv_ticks0=$(awk '{print $14+$15}' "/proc/$SRV_PID/stat" 2>/dev/null || echo 0)
cli_ticks0=$(awk '{print $14+$15}' "/proc/$CLI_PID/stat" 2>/dev/null || echo 0)
srv_rss0=$(awk '/VmRSS/{print $2}' "/proc/$SRV_PID/status" 2>/dev/null || echo 0)
cli_rss0=$(awk '/VmRSS/{print $2}' "/proc/$CLI_PID/status" 2>/dev/null || echo 0)
out=$(nsrun vis timeout 120 "$PROJ/tests/integration/tools/bench" tcp_source \
    "$PUBLIC_IP" 9000 104857600 2>&1)
wait "$BSINK" 2>/dev/null || true
sinkout=$(grep RESULT "$RUN/bench_sink.log" || true)
srv_ticks1=$(awk '{print $14+$15}' "/proc/$SRV_PID/stat" 2>/dev/null || echo 0)
cli_ticks1=$(awk '{print $14+$15}' "/proc/$CLI_PID/stat" 2>/dev/null || echo 0)
srv_rss1=$(awk '/VmRSS/{print $2}' "/proc/$SRV_PID/status" 2>/dev/null || echo 0)
cli_rss1=$(awk '/VmRSS/{print $2}' "/proc/$CLI_PID/status" 2>/dev/null || echo 0)
HZ=$(getconf CLK_TCK)
srv_cpu=$(awk -v a="$srv_ticks0" -v b="$srv_ticks1" -v hz="$HZ" 'BEGIN{printf "%.2f", (b-a)/hz}')
cli_cpu=$(awk -v a="$cli_ticks0" -v b="$cli_ticks1" -v hz="$HZ" 'BEGIN{printf "%.2f", (b-a)/hz}')
info "source: $out"
info "sink:   $sinkout"
info "server cpu=${srv_cpu}s rss=${srv_rss0}->${srv_rss1} kB"
info "client cpu=${cli_cpu}s rss=${cli_rss0}->${cli_rss1} kB"
if echo "$sinkout" | grep -q "RESULT"; then
    pass "TCP throughput benchmark: $(echo "$sinkout" | sed 's/RESULT //')"
else
    fail "TCP throughput benchmark failed"
fi

say "benchmark: UDP throughput (12000 x 1200 byte datagrams)"
: >"$RUN/bench_udp.log"
nsrun cli "$PROJ/nofrp_client" exec --config "$RUN/client.conf" -- \
    "$PROJ/tests/integration/tools/bench" udp_sink 9001 >"$RUN/bench_udp.log" 2>&1 &
USINK=$!
wait_for 5 grep -q READY "$RUN/bench_udp.log"
out=$(nsrun vis timeout 60 "$PROJ/tests/integration/tools/bench" udp_blast \
    "$PUBLIC_IP" 9001 12000 1200 2>&1)
wait "$USINK" 2>/dev/null || true
info "sender: $out"
info "sink:   $(grep RESULT "$RUN/bench_udp.log" || echo 'no result')"
if grep -q RESULT "$RUN/bench_udp.log"; then
    pass "UDP throughput benchmark: $(grep RESULT "$RUN/bench_udp.log" | sed 's/RESULT //')"
else
    fail "UDP throughput benchmark failed"
fi

say "benchmark: emulated WAN (20 ms delay + 0.5% loss each direction)"
if command -v tc >/dev/null 2>&1; then
    nsrun nat tc qdisc add dev wan0 root netem delay 20ms 3ms 25% loss 0.5%
    nsrun srv tc qdisc add dev eth0 root netem delay 20ms 3ms 25%
    sleep 0.5
    out=$(nsrun vis timeout 120 "$PROJ/tests/integration/tools/bench" tcp_rr \
        "$PUBLIC_IP" 7000 300 2>&1)
    info "TCP RTT under emulation: $(echo "$out" | grep RESULT || echo "$out")"
    : >"$RUN/bench_wan_sink.log"
    nsrun cli "$PROJ/nofrp_client" exec --config "$RUN/client.conf" -- \
        "$PROJ/tests/integration/tools/bench" tcp_sink 9002 >"$RUN/bench_wan_sink.log" 2>&1 &
    WSINK=$!
    wait_for 5 grep -q READY "$RUN/bench_wan_sink.log"
    out=$(nsrun vis timeout 120 "$PROJ/tests/integration/tools/bench" tcp_source \
        "$PUBLIC_IP" 9002 20971520 2>&1)
    wait "$WSINK" 2>/dev/null || true
    wan_sink=$(grep RESULT "$RUN/bench_wan_sink.log" || true)
    info "TCP throughput under emulation: source=$(echo "$out" | grep RESULT || echo "$out") sink=${wan_sink}"
    : >"$RUN/bench_wan_udp.log"
    nsrun cli "$PROJ/nofrp_client" exec --config "$RUN/client.conf" -- \
        "$PROJ/tests/integration/tools/bench" udp_sink 9003 >"$RUN/bench_wan_udp.log" 2>&1 &
    WUSINK=$!
    wait_for 5 grep -q READY "$RUN/bench_wan_udp.log"
    nsrun vis timeout 60 "$PROJ/tests/integration/tools/bench" udp_blast \
        "$PUBLIC_IP" 9003 5000 1200 >/dev/null 2>&1
    wait "$WUSINK" 2>/dev/null || true
    info "UDP under emulation: $(grep RESULT "$RUN/bench_wan_udp.log" || echo 'no result')"
    if echo "$wan_sink" | grep -q RESULT; then
        pass "TCP still forwards correctly with 20 ms emulated delay and 0.5% loss"
    else
        fail "TCP forwarding under emulated WAN failed"
    fi
    nsrun nat tc qdisc del dev wan0 root >/dev/null 2>&1 || true
    nsrun srv tc qdisc del dev eth0 root >/dev/null 2>&1 || true
else
    skip "tc/netem is not available; WAN emulation skipped"
fi

say "test: 20 second mixed-load stability"
fds0=$(ls "/proc/$SRV_PID/fd" 2>/dev/null | wc -l)
rss0=$srv_rss1
end=$((SECONDS + 20))
while [ "$SECONDS" -lt "$end" ]; do
    tcp_ok 7000 "stability" >/dev/null 2>&1
    udp_ok 8080 "stability" >/dev/null 2>&1
    sleep 0.2
done
fds1=$(ls "/proc/$SRV_PID/fd" 2>/dev/null | wc -l)
rss1=$(awk '/VmRSS/{print $2}' "/proc/$SRV_PID/status" 2>/dev/null || echo 0)
info "server fds ${fds0:-?} -> ${fds1:-?}, rss ${rss0} -> ${rss1} kB"
if [ "${fds1:-0}" -le $(( ${fds0:-0} + 4 )) ] && [ "${rss1:-0}" -le $(( ${rss0:-0} + 16384 )) ]; then
    pass "no file descriptor or memory growth under 20 s of mixed load"
else
    fail "resource growth detected under sustained load"
fi
if tcp_ok 7000 "final" >/dev/null 2>&1; then pass "tunnel still healthy after the load test";
else fail "tunnel unhealthy after the load test"; fi

say "results"
printf 'passed: %d  failed: %d  skipped: %d\n' "$TESTS_PASS" "$TESTS_FAIL" "$TESTS_SKIP"

if [ "$TESTS_FAIL" -ne 0 ]; then
    show_logs
fi
if [ "$KEEP_ENV" = "1" ]; then
    say "keeping the environment alive (--keep); run 'exit' or Ctrl-C to tear down"
    sleep 3600
fi
[ "$TESTS_FAIL" -eq 0 ]
