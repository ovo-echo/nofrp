# shellcheck shell=bash
# NoFRP integration test helpers.  Sourced by run-tests.sh after the test
# network has been built.

TESTS_PASS=0
TESTS_FAIL=0
TESTS_SKIP=0
CURRENT=""

say()  { printf '\n=== %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
pass() { TESTS_PASS=$((TESTS_PASS + 1)); printf 'PASS  %s\n' "$*"; }
fail() { TESTS_FAIL=$((TESTS_FAIL + 1)); printf 'FAIL  %s\n' "$*"; }
skip() { TESTS_SKIP=$((TESTS_SKIP + 1)); printf 'SKIP  %s\n' "$*"; }

nsrun() { local ns=$1; shift; nsenter --net="/run/netns/$ns" -- "$@"; }

server_pid() { cat "$RUN/server.pid" 2>/dev/null; }
client_pid() { cat "$RUN/client.pid" 2>/dev/null; }

start_server() {
    nsrun srv "$PROJ/nofrp_server" --config "$RUN/server.conf" >>"$RUN/server.log" 2>&1 &
    echo $! >"$RUN/server.pid"
}

stop_server() {
    local pid i; pid=$(server_pid) || true
    [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null
    for i in $(seq 1 30); do
        [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    [ -n "${pid:-}" ] && kill -9 "$pid" 2>/dev/null
    rm -f "$RUN/server.pid"
}

start_client() {
    nsrun cli "$PROJ/nofrp_client" --config "$RUN/client.conf" >>"$RUN/client.log" 2>&1 &
    echo $! >"$RUN/client.pid"
}

stop_client() {
    local pid i; pid=$(client_pid) || true
    [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null
    for i in $(seq 1 40); do
        [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    [ -n "${pid:-}" ] && kill -9 "$pid" 2>/dev/null
    rm -f "$RUN/client.pid"
}

wait_for() { # wait_for TIMEOUT_SECONDS COMMAND...
    local deadline=$((SECONDS + $1)); shift
    while [ "$SECONDS" -lt "$deadline" ]; do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 0.2
    done
    return 1
}

tunnel_up() {
    grep -q "tunnel up" "$RUN/client.log" 2>/dev/null &&
        grep -q "tunnel up" "$RUN/server.log" 2>/dev/null
}

wait_tunnel() {
    wait_for 20 tunnel_up
}

# start_echo PORT -> launches the python TCP+UDP echo server inside the
# business namespace, bound to 0.0.0.0:PORT.
start_echo() {
    local port=$1
    nsrun cli "$PROJ/nofrp_client" exec --config "$RUN/client.conf" -- \
        python3 "$PROJ/tests/integration/tools/echo_server.py" --port "$port" \
        >>"$RUN/echo-$port.log" 2>&1 &
    echo $! >"$RUN/echo-$port.pid"
}

stop_echo() {
    local port=$1 pid
    pid=$(cat "$RUN/echo-$port.pid" 2>/dev/null) || true
    [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null
    rm -f "$RUN/echo-$port.pid"
}

# probe MODE HOST PORT [extra args...] from the visitor namespace
probe() {
    local mode=$1 host=$2 port=$3; shift 3
    nsrun vis timeout 20 python3 "$PROJ/tests/integration/tools/probe.py" "$mode" \
        --host "$host" --port "$port" "$@"
}

tcp_ok() { probe tcp "$PUBLIC_IP" "$1" --payload "${2:-nofrp-test-payload}"; }
udp_ok() { probe udp "$PUBLIC_IP" "$1" --payload "${2:-nofrp-udp}"; }
icmp_ok() { probe icmp "$PUBLIC_IP" 0 --payload "${1:-nofrp-icmp}"; }

echo_peer_seen() { # echo_peer_seen PORT IP
    grep -q "peer=$2:" "$RUN/echo-$1.log" 2>/dev/null
}

show_logs() {
    say "server log (tail)"
    tail -25 "$RUN/server.log" 2>/dev/null
    say "client log (tail)"
    tail -25 "$RUN/client.log" 2>/dev/null
}
