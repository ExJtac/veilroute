#!/usr/bin/env bash
set -euo pipefail

# This lab needs Linux, Python, OpenSSL, iproute2, iptables, curl and noninteractive sudo.
# Its routes, firewall rules and traffic stay inside disposable network namespaces.
project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
lab=$(mktemp -d)
server_ns="vr-s-$BASHPID"
client_ns="vr-c-$BASHPID"
exit_ns="vr-e-$BASHPID"
transport_ns="vr-w-$BASHPID"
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
    for pid in "${socks_job:-}" "${client_job:-}" "${server_job:-}" "${backend_job:-}" "${dns_job:-}"; do
        if [[ -n $pid ]]; then
            stop_job "$pid"
        fi
    done
    for ns in "${created_client:-}" "${created_server:-}" "${created_exit:-}" "${created_transport:-}"; do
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
sudo -n ip netns add "$transport_ns"
created_transport=$transport_ns
sudo -n ip -n "$transport_ns" link set lo up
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
sudo -n ip netns exec "$exit_ns" iptables -t nat -A PREROUTING -i vdown \
    -p udp --dport 53 -j REDIRECT --to-ports 1053

PYTHONPATH="$project/tests" python3 -B - "$lab" "$server_ns" "$client_ns" <<'PY'
import socket
import sys
from pathlib import Path
from test_privacy import generate

directory, server_ns, client_ns = sys.argv[1:]
directory = Path(directory)
generate(directory, "ca", "ca", None)
server = generate(directory, "ca", "server", "serverAuth", "127.0.0.1")
generate(directory, "ca", "replacement", "serverAuth", "127.0.0.1")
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
(directory / "replacement.toml").write_text((directory / "server.toml").read_text()
    .replace("server.crt", "replacement.crt").replace("server.key", "replacement.key"))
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
# shellcheck disable=SC2024
sudo -n ip netns exec "$exit_ns" sudo -n -u "#$owner" /usr/bin/python3 -BEs \
    "$project/tests/fixtures/vpn_dns.py" serve > "$lab/dns.log" 2>&1 &
dns_job=$!

await_log() {
    local log=$1 expected=$2 pid=$3 tries=${4:-50} i
    for ((i=0; i<tries; i++)); do
        if [[ -f $log ]] && grep -q -F "$expected" "$log"; then
            return
        fi
        if ! jobs -pr | grep -Fxq "$pid"; then
            break
        fi
        sleep 0.1
    done
    if [[ -f $log ]] && grep -q -F "$expected" "$log"; then return; fi
    cat "$log" >&2
    return 1
}
await_log "$lab/backend.log" 'Serving HTTP' "$backend_job"
await_log "$lab/dns.log" 'DNS fixture listening' "$dns_job"

wait_carrier() {
    sudo -n ip netns exec "$1" /usr/bin/python3 -BEs - "$2" "$3" <<'PY'
import sys, time
from pathlib import Path

expected, timeout = sys.argv[1:]
carrier = Path("/sys/class/net/vr0/carrier")
deadline = time.monotonic() + int(timeout)
while carrier.read_text().strip() != expected:
    if time.monotonic() >= deadline:
        raise SystemExit(f"TUN carrier did not become {expected}")
    time.sleep(0.05)
PY
}

dns_probe() {
    sudo -n ip netns exec "$1" sudo -n -u "#$owner" /usr/bin/python3 -BEs \
        "$project/tests/fixtures/vpn_dns.py" "$2" "$3"
}

# -Es ignores environment overrides and user-site packages during privileged setup.
start_server() {
    # shellcheck disable=SC2024
    sudo -n ip netns exec "$transport_ns" /usr/bin/python3 -BEs "$project/src/veilroute.py" \
        vpn-server "$lab/$1.toml" > "$lab/server-$2.log" 2>&1 &
    server_job=$!
    await_log "$lab/server-$2.log" 'Listening on' "$server_job"
}

status=0
timeout 8 sudo -n ip netns exec "$transport_ns" /usr/bin/python3 -BEs "$project/src/veilroute.py" \
    vpn-client --once "$lab/client.toml" > "$lab/once.log" 2>&1 || status=$?
test "$status" = 1
grep -qi 'connect' "$lab/once.log"
wait_carrier "$client_ns" 0 2

# shellcheck disable=SC2024
sudo -n ip netns exec "$transport_ns" /usr/bin/python3 -BEs "$project/src/veilroute.py" vpn-client "$lab/client.toml" \
    > "$lab/client.log" 2>&1 &
client_job=$!
await_log "$lab/client.log" 'VPN offline' "$client_job"
wait_carrier "$client_ns" 0 2
dns_probe "$client_ns" 101 offline
start_server server 1
wait_carrier "$client_ns" 1 35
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
dns_probe "$client_ns" 102 online
grep -Eq '^(::ffff:)?10\.73\.0\.1 ' "$lab/backend.log"
# Establish that the same backend actually serves IPv6 on the gateway network.
test "$(request "$server_ns" "$ipv6_url")" = 'Veilroute VPN test'
if request "$client_ns" "$ipv6_url" >/dev/null; then
    printf '%s\n' 'Unexpected IPv6 route' >&2
    exit 1
fi
stop_job "$server_job"
server_job=
wait_carrier "$client_ns" 0 5
test "$(request "$server_ns" "$ipv4_url")" = 'Veilroute VPN test'
if request "$client_ns" "$ipv4_url" >/dev/null; then
    printf '%s\n' 'Traffic remained reachable after the VPN peer stopped' >&2
    exit 1
fi
dns_probe "$client_ns" 103 offline
dns_probe "$server_ns" 104 online
check_socks_reply 2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion 1
test ! -e "$lab/onion"
start_server server 2
wait_carrier "$client_ns" 1 35
test "$(request "$client_ns" "$ipv4_url")" = 'Veilroute VPN test'
dns_probe "$client_ns" 105 online
printf '%s\n' 'Passed cold start, IPv4 NAT, unavailable IPv6, peer loss and automatic recovery'

# An isolated outer transport drops TCP in both directions without sending a FIN
# or RST. Neither process is restarted, and the healthy DNS endpoint stays up.
sudo -n ip netns exec "$transport_ns" iptables -I OUTPUT -o lo -p tcp -j DROP
wait_carrier "$client_ns" 0 55
wait_carrier "$server_ns" 0 15
dns_probe "$client_ns" 106 offline
dns_probe "$server_ns" 107 online
check_socks_reply 2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion 1
test ! -e "$lab/onion"
sudo -n ip netns exec "$transport_ns" iptables -D OUTPUT -o lo -p tcp -j DROP
wait_carrier "$client_ns" 1 45
test "$(request "$client_ns" "$ipv4_url")" = 'Veilroute VPN test'
dns_probe "$client_ns" 108 online
if grep -Eq '^query (101|103|106)$' "$lab/dns.log"; then
    printf '%s\n' 'A DNS request issued during an outage reached the backend' >&2
    exit 1
fi
test "$(grep -c 'VPN peer authenticated' "$lab/client.log")" = 3
printf '%s\n' 'Passed idle TCP blackhole detection, same-process recovery, and outage DNS isolation'

stop_job "$server_job"
server_job=
wait_carrier "$client_ns" 0 5
start_server replacement 3
await_log "$lab/client.log" 'fingerprint mismatch' "$client_job" 450
status=0
wait "$client_job" || status=$?
client_job=
test "$status" = 1
wait_carrier "$client_ns" 0 2
test "$(grep -c 'VPN peer authenticated' "$lab/client.log")" = 3
printf '%s\n' 'Passed same-CA replacement rejection without forwarding or retry'
