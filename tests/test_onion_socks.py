"""Offline SOCKS5 application and Tor stream interoperability checks."""

import hashlib
import os
from pathlib import Path
import secrets
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack, contextmanager, nullcontext
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from onion import circuit, directory, socks
from onion.client import OnionClient


PROJECT = Path(__file__).resolve().parents[1]
ONION = b"2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"
GREETING = b"\x05\x01\x00"


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size-len(data))
        if not chunk:
            raise EOFError("Unexpected EOF from the test peer")
        data.extend(chunk)
    return bytes(data)


def connect_request(host=ONION, port=443, cmd=1, atyp=3):
    value = bytes([len(host)]) + host if atyp == 3 else host
    return bytes([5, cmd, 0, atyp]) + value + struct.pack("!H", port)


def directory_for_period(valid, fresh, until):
    header = b"required-client-protocols Link=4\nparams circwindow=1000\nbandwidth-weights Wgg=10000\n"
    return directory.Directory(header, (valid, fresh, until))


@contextmanager
def proxy(connect, **options):
    with socks.Server(0, connect, **options) as server:
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        worker.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            worker.join(3)
            if worker.is_alive():
                raise RuntimeError("Test listener did not stop")


class GuardSocket(socket.socket):
    """A local socketpair carries actual Tor cells in place of the outer TLS layer."""
    def pending(self):
        return 0


def local_circuit(sock, key_material, window=1000):
    link = circuit.Link.__new__(circuit.Link)
    link.sock = GuardSocket(fileno=sock.detach())
    link.deadline = time.monotonic() + 10
    link.pending = {}
    link.broken = False
    path = circuit.Circuit(link, window)
    path.hops.append(circuit.Hop(key_material, service=True))
    return path


class SocksTests(unittest.TestCase):
    def test_rejects_non_onion_names_ips_udp_and_bind_before_opening_a_circuit(self):
        upstream = Mock(side_effect=AssertionError("Destination reached the upstream connector"))
        cases = [(connect_request(b"example.com"), 2), (connect_request(b"a" + ONION[1:]), 2),
                 (connect_request(ONION + b"/path"), 2), (connect_request(b"\xff" + ONION), 2),
                 (connect_request(port=0), 2), (connect_request(cmd=2), 7),
                 (connect_request(cmd=3), 7), (connect_request(cmd=240), 7),
                 (connect_request(b"\x7f\0\0\1", atyp=1), 8), (connect_request(bytes(16), atyp=4), 8)]
        with proxy(upstream) as address:
            for message, code in cases:
                with self.subTest(message=message), socket.create_connection(address, timeout=3) as client:
                    client.sendall(GREETING + message)
                    self.assertEqual(read_exact(client, 2), b"\x05\0")
                    self.assertEqual(read_exact(client, 10), bytes([5, code, 0, 1]) + bytes(6))
                    self.assertEqual(client.recv(1), b"")
            with socket.create_connection(address, timeout=3) as client:
                client.sendall(b"\x05\x01\x02")
                self.assertEqual(read_exact(client, 2), b"\x05\xff")
        upstream.assert_not_called()

    def test_waits_for_authenticated_connection_and_preserves_refusal(self):
        entered, release = threading.Event(), threading.Event()
        observed = []
        def refused(endpoint):
            observed.append((endpoint.hostname, endpoint.port, len(endpoint.identity)))
            entered.set()
            if not release.wait(3):
                raise TimeoutError()
            raise ConnectionRefusedError()

        with proxy(refused) as address, socket.create_connection(address, timeout=3) as client:
            for fragment in (b"\x05", b"\x01", b"\x00"):
                client.sendall(fragment)
            self.assertEqual(read_exact(client, 2), b"\x05\0")
            request = connect_request(b"SUB." + ONION.upper() + b".", port=8443)
            for fragment in (request[:2], request[2:9], request[9:]):
                client.sendall(fragment)
            self.assertTrue(entered.wait(2))
            client.settimeout(0.08)
            with self.assertRaises(socket.timeout):
                client.recv(1)
            release.set()
            client.settimeout(3)
            self.assertEqual(read_exact(client, 10), b"\x05\x05\0\x01" + bytes(6))
        self.assertEqual(observed, [("sub." + ONION.decode(), 8443, 32)])

    def test_service_end_reason_reaches_socks_before_success(self):
        wire = Mock(window=1000)
        def open_stream(target):
            return nullcontext(circuit.Stream(wire, target.port))
        with proxy(open_stream) as address:
            for reason, status in [(3, 5), (7, 6), (13, 1)]:
                wire.next.return_value = (3, 1, bytes([reason]))
                with self.subTest(reason=reason), socket.create_connection(address, timeout=3) as app:
                    app.sendall(GREETING + connect_request())
                    self.assertEqual(read_exact(app, 12), b"\x05\0" + bytes([5, status, 0, 1]) + bytes(6))

    def test_bidirectional_stream_through_real_socks_and_encrypted_relay_cells(self):
        source = secrets.token_bytes(360_000)
        banner = b"Ready\r\n"
        errors = []
        finished = threading.Event()
        key_material = secrets.token_bytes(128)
        reverse = key_material[32:64] + key_material[:32] + key_material[96:] + key_material[64:96]
        left, right = socket.socketpair()
        local = local_circuit(left, key_material, window=100)
        peer = local_circuit(right, reverse, window=100)
        peer.link.pending[local.id] = peer.link.pending.pop(peer.id)
        peer.id = local.id

        def service_peer():
            try:
                self.assertEqual(peer.next(), (1, 1, b":443\0"))
                peer.send(4, 1, b"")
                peer.send(2, 1, banner)
                peer.link.send_cell(0, 0, b"")  # Channel padding before the uploader is ready.
                peer.send(10, 0, b"")  # Circuit padding must also leave local I/O available.
                received = bytearray()
                cells = 0
                while len(received) < len(source):
                    command, sid, data = peer.next()
                    self.assertEqual((command, sid), (2, 1))
                    received.extend(data)
                    cells += 1
                    if cells % 100 == 0:
                        digest = peer.hops[-1].backward_hash.digest()[:20]
                        peer.send(5, 0, b"\x01\x00\x14" + digest)
                    if cells % 50 == 0:
                        peer.send(5, 1, b"")
                self.assertEqual(received, source)
                self.assertGreater(cells, 700)
                peer.send(2, 1, hashlib.sha256(received).digest())
                peer.send(3, 1, b"\x06")
            except BaseException as error:
                errors.append(error)
            finally:
                finished.set()

        worker = threading.Thread(target=service_peer)
        worker.start()
        @contextmanager
        def open_stream(endpoint):
            stream = circuit.Stream(local, endpoint.port)
            try:
                yield stream
            finally:
                stream.close()
        try:
            with proxy(open_stream) as address, socket.create_connection(address, timeout=8) as app:
                app.sendall(GREETING + connect_request())
                self.assertEqual(read_exact(app, 12), b"\x05\0\x05\0\0\x01" + bytes(6))
                self.assertEqual(read_exact(app, len(banner)), banner)  # Service speaks first.
                app.sendall(source)
                self.assertEqual(read_exact(app, 32), hashlib.sha256(source).digest())
                self.assertEqual(app.recv(1), b"")
            self.assertTrue(finished.wait(3))
            if errors:
                raise errors[0]
        finally:
            local.link.close()
            peer.link.close()
            worker.join(3)

    def test_outbound_windows_require_earned_and_authenticated_credit(self):
        hop = SimpleNamespace(forward_hash=hashlib.sha3_256(b"test checkpoint"))
        path = Mock(window=100, hops=[hop])
        path.next.return_value = (4, 1, b"")
        stream = circuit.Stream(path, 80)
        for _ in range(100):
            stream.sendall(b"x")
        self.assertEqual(stream.writable_bytes, 0)
        with self.assertRaises(ConnectionError):
            stream.sendall(b"more")
        digest = hop.forward_hash.digest()[:20]
        valid = b"\x01\x00\x14" + digest
        for invalid in (b"", b"\0\0\x14" + digest, valid[:-1], b"\x01\x00\x14" + bytes(20),
                        b"\x01\x00\x40" + digest):
            with self.assertRaises(ValueError):
                stream.acknowledge(0, invalid)
            self.assertEqual(stream.writable_bytes, 0)
        stream.acknowledge(0, valid)
        self.assertGreater(stream.writable_bytes, 0)
        with self.assertRaises(ValueError):
            stream.acknowledge(0, valid)
        stream.acknowledge(1, b"")
        stream.acknowledge(1, b"")
        with self.assertRaises(ValueError):
            stream.acknowledge(1, b"")
        # At least one cell per delivery window always has unpredictable padding,
        # including when the application provides only full-size payloads.
        path.send.reset_mock()
        stream.pad_position = 50
        stream.sendall(b"x" * (100 * circuit.PAYLOAD - 24))
        sizes = [len(call.args[2]) for call in path.send.call_args_list]
        self.assertCountEqual(sizes, [circuit.PAYLOAD] * 99 + [circuit.PAYLOAD - 24])
        for parameter in ("sendme_emit_min_version", "sendme_accept_min_version"):
            signed_fields = f"required-client-protocols Link=4\nparams {parameter}=2\n".encode()
            with self.assertRaisesRegex(ValueError, "newer Tor flow-control"):
                directory.Directory(signed_fields, (0, 1, 2))

    def test_vpn_loss_resets_an_established_idle_connection(self):
        left, right = socket.socketpair()
        path = local_circuit(left, secrets.token_bytes(128))
        lost = threading.Event()
        def check_network():
            if lost.is_set():
                raise ConnectionError("The VPN tunnel is down")
        stream = SimpleNamespace(circuit=path, writable_bytes=100)
        try:
            with proxy(lambda endpoint: nullcontext(stream), check_network=check_network) as address, \
                 socket.create_connection(address, timeout=3) as app:
                app.sendall(GREETING + connect_request())
                self.assertEqual(read_exact(app, 12), b"\x05\0\x05\0\0\x01" + bytes(6))
                lost.set()
                with self.assertRaises(ConnectionResetError):
                    app.recv(1)
                self.assertTrue(path.link.broken)
        finally:
            path.link.close()
            right.close()

    def test_limits_unnegotiated_connections_and_releases_capacity(self):
        upstream = Mock()
        with proxy(upstream) as address, ExitStack() as sockets:
            held = []
            for _ in range(socks.MAX_CLIENTS):
                app = sockets.enter_context(socket.create_connection(address, timeout=2))
                app.sendall(GREETING)
                self.assertEqual(read_exact(app, 2), b"\x05\0")
                held.append(app)
            with socket.create_connection(address, timeout=2) as extra:
                self.assertEqual(extra.recv(1), b"")
            held[0].close()
            until = time.monotonic() + 2
            while time.monotonic() < until:
                with socket.create_connection(address, timeout=2) as replacement:
                    try:
                        replacement.sendall(GREETING)
                        result = read_exact(replacement, 2)
                    except (EOFError, ConnectionError):
                        time.sleep(0.01)
                        continue
                    self.assertEqual(result, b"\x05\0")
                    break
            else:
                self.fail("The listener did not release the closed connection's slot")
        upstream.assert_not_called()

    def test_running_cli_denies_clearnet_without_creating_state(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state"
            command = [sys.executable, "-BEs", str(PROJECT / "src/veilroute.py"), "onion-socks",
                       "--tor-only", "--port", "0", "--state-dir", str(state)]
            if os.geteuid() == 0:
                result = subprocess.run(command, capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"ordinary user", result.stderr)
                self.assertFalse(state.exists())
                return
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                self.assertTrue(select.select([process.stderr], [], [], 5)[0])
                ready = process.stderr.readline().decode()
                self.assertTrue(ready.startswith("Onion SOCKS5 listening on 127.0.0.1:"), ready)
                port = int(ready.rsplit(":", 1)[1])
                with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
                    connection.sendall(GREETING + connect_request(b"example.invalid"))
                    self.assertEqual(read_exact(connection, 12)[3], 2)
                self.assertFalse(state.exists())
            finally:
                process.terminate()
                stdout, diagnostic = process.communicate(timeout=5)
            self.assertEqual(stdout, b"")
            self.assertNotIn(b"example.invalid", diagnostic)

    def test_directory_single_bootstrap_refresh_and_namespace_recheck(self):
        with tempfile.TemporaryDirectory() as folder:
            args = SimpleNamespace(tor_only=False, vpn_interface="vr0", state_dir=Path(folder))
            with patch("onion.client.os.geteuid", return_value=1000):
                client = OnionClient(args, Mock())
            now = time.time()
            first = directory_for_period(now-10, now+3600, now+7200)
            second = directory_for_period(now+3600, now+7200, now+10800)
            results = []
            with (
                patch("onion.client.protected_namespace") as check,
                patch("onion.client.time.time", return_value=now) as clock,
                patch("onion.client.load_network", side_effect=[(first, ("a",)), (first, ("a",)), (second, ("b",))]) as load,
            ):
                workers = [threading.Thread(target=lambda: results.append(client.network())) for _ in range(4)]
                for worker in workers:
                    worker.start()
                for worker in workers:
                    worker.join(3)
                self.assertEqual(results, [(first, ("a",))] * 4)
                self.assertEqual(load.call_count, 1)
                clock.return_value = first.fresh
                self.assertEqual(client.network(), (first, ("a",)))
                clock.return_value += 59
                self.assertEqual(client.network(), (first, ("a",)))
                self.assertEqual(load.call_count, 2)
                clock.return_value += 1
                self.assertEqual(client.network(), (second, ("b",)))
                check.side_effect = ConnectionError("VPN tunnel is down")
                with self.assertRaises(ConnectionError):
                    client.network()
                self.assertEqual(load.call_count, 3)
                self.assertEqual(check.call_count, 8)

    def test_directory_retry_never_extends_past_signed_expiration(self):
        with tempfile.TemporaryDirectory() as folder:
            args = SimpleNamespace(tor_only=True, state_dir=Path(folder))
            info = directory_for_period(100, 160, 200)
            with (
                patch("onion.client.os.geteuid", return_value=1000),
                patch("onion.client.time.time", return_value=190) as clock,
                patch("onion.client.load_network", side_effect=[(info, ()), OSError("offline")]) as load,
            ):
                client = OnionClient(args, Mock())
                self.assertEqual(client.network(), (info, ()))
                clock.return_value = 199
                self.assertEqual(client.network(), (info, ()))
                clock.return_value = 200
                with self.assertRaisesRegex(OSError, "offline"):
                    client.network()
                self.assertEqual(load.call_count, 2)

    def test_directory_expiry_during_rendezvous_blocks_socks_success(self):
        info = directory_for_period(100, 160, 200)
        clock = Mock(return_value=190)
        stream = Mock()
        completion = 199

        def rendezvous(*args):
            clock.return_value = completion
            return nullcontext(stream)

        with (
            patch("onion.client.os.geteuid", return_value=1000),
            patch("onion.client.time", SimpleNamespace(time=clock, monotonic=lambda: 1000)),
            patch("onion.client.Link") as link,
            patch("onion.client.open_service", side_effect=rendezvous),
        ):
            client = OnionClient(SimpleNamespace(tor_only=True, state_dir=None), Mock())
            with patch.object(client, "network", return_value=(info, ("guard",))):
                with client.connect(object()) as established:
                    self.assertIs(established, stream)
                    self.assertEqual(link.return_value.deadline, 1180)
                link.assert_called_once_with("guard", 1010)
                clock.return_value = 190
                completion = 200
                with proxy(client.connect) as address, socket.create_connection(address, timeout=3) as app:
                    app.sendall(GREETING + connect_request())
                    self.assertEqual(read_exact(app, 12), b"\x05\0\x05\x01\0\x01" + bytes(6))
                    self.assertEqual(app.recv(1), b"")
            self.assertEqual(link.call_count, 2)
            stream.sendall.assert_not_called()
