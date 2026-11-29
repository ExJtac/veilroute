#!/usr/bin/env bash
set -euo pipefail

# This lab needs Linux, Python, OpenSSL, iproute2, iptables, curl and noninteractive sudo.
# Its routes, firewall rules and traffic stay inside disposable network namespaces.
project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
lab=$(mktemp -d)
server_ns="vr-s-$BASHPID"
client_ns="vr-c-$BASHPID"
exit_ns="vr-e-$BASHPID"
owner=$(id -u)

stop_job() {
    local pid=$1
    # sudo monitors can switch to root while the command runs as the test user.
    if jobs -pr | grep -Fxq "$pid"; then
        sudo -n kill -TERM "$pid"
    fi
    wait "$pid" || true
}

cleanup() {
    for pid in "${socks_job:-}" "${client_job:-}" "${server_job:-}" "${backend_job:-}"; do
        if [[ -n $pid ]]; then
            stop_job "$pid"
        fi
    done
    for ns in "${created_client:-}" "${created_server:-}" "${created_exit:-}"; do
        if [[ -n $ns ]]; then
            sudo -n ip netns delete "$ns"
        fi
    done
    rm -rf -- "$lab"
}
trap cleanup EXIT

sudo -n ip netns add "$server_ns"
created_server=$server_ns
sudo -n ip netns add "$client_ns"
created_client=$client_ns
sudo -n ip netns add "$exit_ns"
created_exit=$exit_ns
for ns in "$server_ns" "$client_ns"; do
    sudo -n ip -n "$ns" link set lo up
    sudo -n ip -n "$ns" tuntap add dev vr0 mode tun user "$owner"
    sudo -n ip -n "$ns" link set vr0 mtu 1280 up
done
sudo -n ip -n "$server_ns" addr add 10.72.0.1/24 dev vr0
sudo -n ip -n "$client_ns" addr add 10.72.0.2/24 dev vr0
sudo -n ip -n "$client_ns" route add default dev vr0
sudo -n ip link add vup netns "$server_ns" type veth peer name vdown netns "$exit_ns"
sudo -n ip -n "$server_ns" addr add 10.73.0.1/24 dev vup
sudo -n ip -n "$exit_ns" addr add 10.73.0.2/24 dev vdown
sudo -n ip -n "$server_ns" -6 addr add fd72:73::1/64 dev vup nodad
sudo -n ip -n "$exit_ns" -6 addr add fd72:73::2/64 dev vdown nodad
sudo -n ip -n "$server_ns" link set vup up
sudo -n ip -n "$exit_ns" link set vdown up
sudo -n ip netns exec "$server_ns" sysctl -qw net.ipv4.ip_forward=1
sudo -n ip netns exec "$server_ns" iptables -t nat -A POSTROUTING \
    -s 10.72.0.2/32 -o vup -j MASQUERADE

PYTHONPATH="$project/tests" python3 -B - "$lab" "$server_ns" "$client_ns" <<'PY'
import socket
import sys
from pathlib import Path
from test_privacy import generate

directory, server_ns, client_ns = sys.argv[1:]
directory = Path(directory)
generate(directory, "ca", "ca", None)
server = generate(directory, "ca", "server", "serverAuth", "127.0.0.1")
client = generate(directory, "ca", "client", "clientAuth")
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

(directory / "server.toml").write_text(f'''
listen = {{ ip = "127.0.0.1", port = {port} }}
[tls]
ca = "ca.crt"
cert = "server.crt"
key = "server.key"
client_pin_sha256 = "{client}"
[tun]
interface = "vr0"
namespace = "{server_ns}"
client_ip = "10.72.0.2"
''')
(directory / "client.toml").write_text(f'''
first = {{ ip = "127.0.0.1", port = {port} }}
[tun]
interface = "vr0"
namespace = "{client_ns}"
client_ip = "10.72.0.2"
[[layer]]
ca = "ca.crt"
cert = "client.crt"
key = "client.key"
verify_ip = "127.0.0.1"
pin_sha256 = "{server}"
''')
PY

mkdir "$lab/www"
printf '%s\n' 'Veilroute VPN test' > "$lab/www/index.html"
# The invoking user owns the temporary logs.
# shellcheck disable=SC2024
sudo -n ip netns exec "$exit_ns" sudo -n -u "#$owner" python3 -Bu -m http.server \
    --bind :: --directory "$lab/www" 8125 > "$lab/backend.log" 2>&1 &
backend_job=$!

await_log() {
    local log=$1 expected=$2 pid=$3
    for _ in {1..50}; do
        if [[ -f $log ]] && grep -q -F "$expected" "$log"; then
            return
        fi
        if ! jobs -pr | grep -Fxq "$pid"; then
            break
        fi
        sleep 0.1
    done
    cat "$log" >&2
    return 1
}
await_log "$lab/backend.log" 'Serving HTTP' "$backend_job"

# -Es ignores environment overrides and user-site packages during privileged setup.
# shellcheck disable=SC2024
sudo -n /usr/bin/python3 -BEs "$project/src/veilroute.py" vpn-server "$lab/server.toml" \
    > "$lab/server.log" 2>&1 &
server_job=$!
await_log "$lab/server.log" 'Listening on' "$server_job"

# shellcheck disable=SC2024
sudo -n /usr/bin/python3 -BEs "$project/src/veilroute.py" vpn-client "$lab/client.toml" \
    > "$lab/client.log" 2>&1 &
client_job=$!
await_log "$lab/client.log" 'VPN peer authenticated' "$client_job"

# shellcheck disable=SC2024
sudo -n ip netns exec "$client_ns" sudo -n -u "#$owner" /usr/bin/python3 -BEs \
    "$project/src/veilroute.py" onion-socks --port 0 --state-dir "$lab/onion" > "$lab/socks.log" 2>&1 &
socks_job=$!
await_log "$lab/socks.log" 'Onion SOCKS5 listening' "$socks_job"
socks_port=$(sed -n 's/^Onion SOCKS5 listening on 127\.0\.0\.1:\([0-9][0-9]*\)$/\1/p' "$lab/socks.log")

check_socks_reply() {
    sudo -n ip netns exec "$client_ns" sudo -n -u "#$owner" /usr/bin/python3 -BEs \
        - "$socks_port" "$1" "$2" <<'PY'
import socket
import sys

port, name, expected = sys.argv[1:]
host = name.encode("ascii")
with socket.create_connection(("127.0.0.1", int(port)), timeout=4) as sock, sock.makefile("rb") as reply:
    sock.sendall(b"\x05\x01\0\x05\x01\0\x03" + bytes([len(host)]) + host + b"\0\x50")
    assert reply.read(2) == b"\x05\0"
    assert reply.read(10) == bytes([5, int(expected), 0, 1]) + bytes(6)
    assert reply.read(1) == b""
PY
}
check_socks_reply example.invalid 2
test ! -e "$lab/onion"

request() {
    local ns=$1 url=$2
    sudo -n ip netns exec "$ns" sudo -n -u "#$owner" \
        curl --disable --noproxy '*' --max-time 3 --fail --silent "$url"
}

ipv4_url='http://10.73.0.2:8125/'
ipv6_url='http://[fd72:73::2]:8125/'
test "$(request "$client_ns" "$ipv4_url")" = 'Veilroute VPN test'
grep -Eq '^(::ffff:)?10\.73\.0\.1 ' "$lab/backend.log"
# Establish that the same backend actually serves IPv6 on the gateway network.
test "$(request "$server_ns" "$ipv6_url")" = 'Veilroute VPN test'
if request "$client_ns" "$ipv6_url" >/dev/null; then
    printf '%s\n' 'Unexpected IPv6 route' >&2
    exit 1
fi
stop_job "$server_job"
server_job=
test "$(request "$server_ns" "$ipv4_url")" = 'Veilroute VPN test'
if request "$client_ns" "$ipv4_url" >/dev/null; then
    printf '%s\n' 'Traffic remained reachable after the VPN peer stopped' >&2
    exit 1
fi
for _ in {1..50}; do
    if [[ $(sudo -n ip netns exec "$client_ns" cat /sys/class/net/vr0/carrier) == 0 ]]; then break; fi
    sleep 0.1
done
check_socks_reply 2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion 1
test ! -e "$lab/onion"
printf '%s\n' 'Passed TUN traffic, IPv4 NAT, unavailable IPv6, SOCKS name filtering and peer-loss isolation'
