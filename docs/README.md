# Veilroute

Veilroute is a free, self-hosted, MIT-licensed privacy prototype. It includes an IPv4 VPN for Linux, a relay for your own private TCP services, and a client for public v3 `.onion` services. Applications can reach onion services through a local SOCKS5 proxy, or fetch a page with the built-in HTTP client. You supply the VPN server. Public onion connections use the volunteer Tor network.

The VPN and relay protocols and the public onion client are written for this project. They run on Python 3.11 or newer and use system TLS. The onion client also needs OpenSSL's `libcrypto` version 3 or newer for AES, Ed25519 verification and X25519. It has no pip dependencies and runs without a Tor daemon or another VPN client. Linux VPN setup requires iproute2 and a TUN device with carrier control.

The VPN carries authenticated IPv4 packets in TLS 1.3. In the setup below, applications run in a dedicated Linux network namespace. Its only outbound interface is the tunnel. The private relay mode uses one to four separate, mutually authenticated TLS sessions. Each relay accepts one configured client identity and forwards to its configured next hop.

## Create the peer identities

Run these commands in a private working directory to generate an example VPN pair. Substitute the Linux server's reachable numeric IP for `203.0.113.42`. The OpenSSL command here provisions certificates. Veilroute uses the runtime's TLS interface.

```sh
umask 077
server_ip=203.0.113.42
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
  -keyout ca.key -out ca.crt -days 365 -subj '/CN=Veilroute VPN CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign'

make_leaf() {
  name=$1
  usage=$2
  san=${3:-}
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -keyout "$name.key" -out "$name.csr" -subj "/CN=$name"
  {
    printf 'extendedKeyUsage=%s\n' "$usage"
    if [ -n "$san" ]; then printf 'subjectAltName=IP:%s\n' "$san"; fi
  } | openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key \
    -CAcreateserial -days 90 -extfile /dev/stdin -out "$name.crt"
}
make_leaf server serverAuth "$server_ip"
make_leaf client clientAuth
openssl x509 -in server.crt -outform DER | openssl dgst -sha256
openssl x509 -in client.crt -outform DER | openssl dgst -sha256
```

Save the hex fingerprint for each leaf. Transfer only the identity pair needed by each host, both halves' public fingerprints, and `ca.crt` over a trusted channel. Store `ca.key` securely outside the production hosts. Use private directories and file permissions for leaf keys and configs. To rotate a certificate, provision the replacement and update its peer's fingerprint together.

## Run an IPv4 VPN

Use different hosts for the normal client and server deployment. Use a private tunnel subnet that is unused on both hosts. Put each TOML file next to its certificate files, or set the certificate paths explicitly.

On the server, create a persistent TUN owned by the ordinary account that runs Veilroute.

```sh
sudo ip tuntap add dev vr0 mode tun user "$(id -u)"
sudo ip addr add 10.72.0.1/24 dev vr0
sudo ip link set vr0 mtu 1280 up
```

`server.toml`

```toml
listen = { ip = "0.0.0.0", port = 7443 }

[tls]
ca = "ca.crt"
cert = "server.crt"
key = "server.key"
client_pin_sha256 = "REPLACE_WITH_CLIENT_SHA256"

[tun]
interface = "vr0"
client_ip = "10.72.0.2"
```

```sh
python3 -BEs src/veilroute.py vpn-server /path/to/server.toml
```

Allow incoming TCP 7443 from the intended client in your server firewall. For an Internet-exit server, enable IPv4 forwarding and configure the gateway firewall to permit forwarding from `vr0` to the chosen WAN interface, permit established return traffic, and masquerade source `10.72.0.2/32` on the WAN interface. Deny forwarding to private or management networks unless you specifically intend to expose them. This iptables example allows one destination subnet. On a dedicated test server, replace the example WAN device and destination with the actual values and integrate these rules with the existing firewall policy.

```sh
wan=eth0
destination=192.0.2.0/24
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -N VEILROUTE_EGRESS
sudo iptables -A VEILROUTE_EGRESS -o "$wan" -s 10.72.0.2/32 \
  -d "$destination" -j ACCEPT
sudo iptables -A VEILROUTE_EGRESS -j DROP
sudo iptables -I FORWARD -i vr0 -j VEILROUTE_EGRESS
sudo iptables -I FORWARD -i "$wan" -o vr0 -d 10.72.0.2/32 \
  -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -t nat -A POSTROUTING -o "$wan" -s 10.72.0.2/32 -j MASQUERADE
```

To allow general Internet egress, put any private and management destination denies before a broader allow in `VEILROUTE_EGRESS`. Restrict access to services hosted on the VPN server itself with its input policy.

On the client, create a namespace with loopback and the TUN interface. Set a DNS resolver that the server can reach through the tunnel. Linux's `ip netns exec` bind-mounts the namespace's resolver files for commands you launch through it.

```sh
sudo ip netns add veilroute
sudo ip -n veilroute link set lo up
sudo ip -n veilroute tuntap add dev vr0 mode tun user "$(id -u)"
sudo ip -n veilroute addr add 10.72.0.2/24 dev vr0
sudo ip -n veilroute link set vr0 mtu 1280 up
sudo ip -n veilroute route add default dev vr0
sudo install -d -m 0755 /etc/netns/veilroute
printf 'nameserver %s\n' YOUR_TUNNEL_REACHABLE_DNS_IPV4 | sudo tee /etc/netns/veilroute/resolv.conf
printf 'hosts: files dns\n' | sudo tee /etc/netns/veilroute/nsswitch.conf
```

`client.toml`

```toml
first = { ip = "203.0.113.42", port = 7443 }

[tun]
interface = "vr0"
namespace = "veilroute"
client_ip = "10.72.0.2"

[[layer]]
ca = "ca.crt"
cert = "client.crt"
key = "client.key"
verify_ip = "203.0.113.42"
pin_sha256 = "REPLACE_WITH_SERVER_SHA256"
```

Run the client from a trusted source directory under your ordinary login. It uses `sudo` to open TUN in the existing namespace, returns to the host network namespace for TLS transport, then drops to your login user before opening the TLS session. Use this setup for standalone client processes that do their own networking. Host services, shared filesystem sockets and existing desktop browser instances can make requests outside this namespace. The example overrides the normal DNS and hosts configuration for the launched program. A resolver daemon reachable over a shared socket may still service requests on the host.

```sh
sudo /usr/bin/python3 -BEs src/veilroute.py vpn-client /path/to/client.toml
# After "VPN peer authenticated", run an application from another terminal.
sudo ip netns exec veilroute sudo -u "#$(id -u)" env \
  -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  curl --disable --noproxy '*' https://YOUR_TEST_HOST/
```

The client automatically reconnects if the server starts late, restarts, or becomes unreachable. Retry delays start at one second, double up to 30 seconds, and reset after a session lasts at least 30 seconds. To exit on the first connection failure or disconnect, use `vpn-client --once /path/to/client.toml`.

Both VPN endpoints hold their TUN carrier down while disconnected. After authenticating the configured peer, they discard queued packets before enabling the interface. Each retry checks the configured certificates, fingerprints and protocol again. Certificate verification errors, a mismatched pin, invalid VPN frames and local device failures stop the client with a diagnostic. A peer that closes the connection silently can trigger retries. Check both ends' configured identities if that continues. Restart the process after changing its configuration or credentials.

Veilroute enables TCP keepalives on its network hops. On Linux, idle probes start after 15 seconds, with five seconds between probes, a count of three, and a 30-second TCP user timeout for stalled connections. The kernel determines when a silent failure becomes visible. Applications may need to open new connections after recovery. [Linux TCP socket options](https://man7.org/linux/man-pages/man7/tcp.7.html)

Stop the client and the server with Ctrl-C. On the client, delete the namespace with `sudo ip netns delete veilroute` after its applications exit. Remove the resolver files you created if you retire that setup. On the server, delete the persistent interface with `sudo ip tuntap del dev vr0 mode tun` and remove any routing or firewall rules you added for this deployment.

## Fetch a public onion page

Start the VPN and allow its server to reach public Tor directory and relay IPs. Run this command from the Veilroute checkout. At the hidden prompt, paste a complete HTTP or HTTPS v3 onion URL. A successful request writes the body to the named file. The Tor Project publishes its own onion addresses. [Tor Project onion services](https://onion.torproject.org/)

```sh
umask 077
sudo ip netns exec veilroute sudo -u "#$(id -u)" /usr/bin/python3 -BEs \
  src/veilroute.py onion-get > response.html
```

For a public example, this retrieves the Tor Project's crawler rules. The namespace's DNS settings are unnecessary for this command. It connects to numeric directory and guard addresses and carries the onion request inside an authenticated circuit.

```sh
printf '%s\n' 'http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/robots.txt' | \
  sudo ip netns exec veilroute sudo -u "#$(id -u)" /usr/bin/python3 -BEs \
  src/veilroute.py onion-get --max-bytes 65536 > robots.txt
```

The default requires a Linux namespace containing only loopback and the named TUN device (`vr0` by default). Use `--vpn-interface NAME` for a different TUN name. The check establishes which interfaces the process can use. The VPN setup determines who owns the tunnel and where it leads. For a Tor connection using your current network, select `--tor-only` explicitly. In that mode the directory servers and entry guard can see your network's public IP.

On first use, Veilroute downloads the signed public relay directory. It requires a majority of pinned authority identities and verifies relay descriptions against their signed digests. It keeps the public directory, entry guards, and time-limited second-layer guards under `$XDG_STATE_HOME/veilroute/onion`, defaulting to `~/.local/state/veilroute/onion`. VPN and Tor-only modes have separate state files and guard selections. Use `--state-dir` for a different private directory. Reusing it keeps guard selection stable across invocations. Requested URLs, service descriptors and response bodies are kept in memory until the command exits, apart from the output you select.

When a directory refresh comes due, Veilroute looks for a newer signed consensus. If the authorities are unreachable or the new relay descriptions are incomplete, it can open connections with its complete, verified directory until the signed expiration time. An older response cannot replace a still-valid cached consensus. The running SOCKS proxy retries on the first request after 60 seconds or at expiration, whichever comes first. Circuit setup must finish before the directory expires. After expiration, new connections require a valid replacement. [Tor directory validity times](https://spec.torproject.org/dir-spec/consensus-formats.html#item:fresh-until)

Veilroute checks the onion address and its signed descriptor, then authenticates the service at rendezvous before sending application data. For HTTPS, `onion-get` also verifies the service certificate and hostname. It fetches one response with an HTTP GET, rejects redirects, and writes the body only after the complete response passes its size checks. The default limit is 8 MiB. Client-authorized services and proof-of-work prioritization are outside the current feature set. [Tor v3 onion-service protocol](https://spec.torproject.org/rend-spec/index.html)

## Connect an application to an onion service

Start the VPN, then run the proxy as your ordinary account inside its network namespace. The listener binds to `127.0.0.1:9901` inside that namespace. Use `--port` to choose another local port.

```sh
sudo ip netns exec veilroute sudo -u "#$(id -u)" /usr/bin/python3 -BEs \
  src/veilroute.py onion-socks
```

Run the application in the same namespace. Configure it to send hostnames to a SOCKS5 proxy. For curl, `socks5h` sends the hostname to Veilroute and `--noproxy ''` disables proxy bypass rules. This example exercises the complete connection with curl's normal HTTPS certificate verification.

```sh
sudo ip netns exec veilroute sudo -u "#$(id -u)" \
  curl --disable --noproxy '' --proxy socks5h://127.0.0.1:9901 --fail \
  https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/robots.txt
```

The proxy accepts SOCKS5 TCP CONNECT requests addressed to valid v3 onion hostnames. It rejects ordinary domains, IP literals, UDP and BIND before opening an upstream connection. Each accepted stream has its own authenticated circuits. Applications handle their own application protocol, TLS and cookies. A browser can issue separate network requests through extensions, DNS or other processes. The proxy governs the connections the application sends to it. [SOCKS5 protocol](https://www.rfc-editor.org/rfc/rfc1928.html)

Up to eight local connections can run at once. An idle stream expires after five minutes. A local EOF closes the Tor stream. Protocols that depend on a TCP half-close to trigger a response can therefore end early. In VPN mode the proxy checks the tunnel before accepting an upstream connection and monitors it during established sessions. A detected tunnel loss resets the application's connection. The listener stays available for use after the VPN reconnects. Stop the proxy with Ctrl-C. [Tor stream closing](https://spec.torproject.org/tor-spec/closing-streams.html)

The listener uses SOCKS5 without a password. Processes that can reach its loopback socket can use it. For the optional `--tor-only` mode, this includes other accounts sharing the host network namespace.

## Route a private service through relays

For three TLS layers, deploy an entry relay, a middle relay and a service relay. Generate separate CAs and separate client credentials for each layer using the certificate procedure above. Each relay trusts the client credential for its own layer. The client verifies the IP SAN and exact certificate fingerprint for each relay. Intermediate relays forward opaque inner TLS records to their configured peer. Use different hosts and operators if the separation of those roles matters to your threat model.

On the entry relay, `forward.toml` can look like this.

```toml
listen = { ip = "0.0.0.0", port = 7443 }
next = { ip = "198.51.100.43", port = 7443 }

[tls]
ca = "entry-ca.crt"
cert = "entry.crt"
key = "entry.key"
client_pin_sha256 = "REPLACE_WITH_ENTRY_CLIENT_SHA256"
```

```sh
python3 -BEs src/veilroute.py forward /path/to/forward.toml
```

Use the same command on the middle relay with its own TLS identity and the service relay's IP as `next`. Run `forward` on the service relay with its own TLS identity and an explicit backend, for example `next = { ip = "127.0.0.1", port = 8080 }`. Firewall each listener to accept connections from its intended preceding endpoint.

On the client, reuse the `first` and `[[layer]]` fields from the VPN client example. Set `first` to the entry relay and include one `[[layer]]` table per relay, in order. Add `listen = { ip = "127.0.0.1", port = 9900 }` as a top-level field and omit the `[tun]` table. Veilroute opens one relay chain per local TCP connection. Send local requests to the loopback proxy.

```sh
python3 -BEs src/veilroute.py proxy /path/to/proxy.toml
curl --disable --noproxy '*' http://127.0.0.1:9900/
```

The same relay topology can carry the VPN by making the last hop a `vpn-server` instead of a `forward` and using that server's credentials for the final layer.

## Security scope and verification

- VPN traffic leaves the VPN server toward its destination. The operator can observe its egress. Use end-to-end application encryption where relevant.
- A relay can observe its adjacent addresses, traffic sizes and timing. The final relay can see the unencrypted backend protocol. Fixed relay paths, client certificates and traffic correlation limit anonymity. The service mode has no public directory, relays selected by the network, cover traffic, or mechanism to hide a service from its final relay.
- With the public onion client inside the VPN, the VPN operator sees connections to Tor directory servers and the entry guard. The onion service can read the HTTP request. Timing, volume, client behavior, and identifying information in a URL or request can still link activity. The client has its own TLS and circuit behavior and does not implement Tor Browser's fingerprinting defenses.
- The VPN carries IPv4 over TCP and serves one authenticated client per listener. Packet loss can delay later traffic on the same connection. The private TCP proxy is intended for protocols such as HTTP whose responses do not require the requester to half-close first.
- The kernel, Python runtime, TLS implementation, local host and chosen servers remain in the trust model. The code is an unaudited prototype. It provides no guarantee against a compromised device, correlation, phishing or personal information disclosure.

```sh
python3 -B -m unittest discover -s tests -v
# Linux with sudo, iproute2, iptables, curl, and OpenSSL
bash tests/test_linux_vpn.sh
```

The Python suite runs offline. It exercises authority quorum, relay and service authentication, Tor's published rendezvous vector, guard selection, HTTP response bounds, HTTPS hostname verification and SOCKS5 negotiation. Signed directory fixtures cover outages, expiration, incomplete updates and concurrent refreshes sharing one guard database. The suite also transfers data through encrypted relay cells, checks both flow-control windows, and verifies that tunnel loss resets an idle application connection. The Linux test uses real TUN devices, routing, NAT and an isolated DNS responder. It covers cold start, server restart, a silent TCP outage, DNS requests issued during disconnection, and rejection of a replacement certificate signed by the trusted CA. It waits for the kernel's idle-peer timeout. The public examples above depend on current directory and service availability.

## Maintaining the public repository

Commit and push the latest intended Veilroute source, tests and documentation to its standalone public GitHub repository under the MIT license. Identify unfinished features and state which checks ran. Keep private product code, deployment credentials, customer data and build output out of published commits.

[MIT license](../LICENSES/MIT.txt)
