import asyncio
import errno
import hashlib
import ipaddress
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock, Mock, call, patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from transport import (
    FORWARD_READY, VPN_READY, Chain, close, endpoint, forwarding, send, serve, tls_context,
    until_either,
)
from tunnel import Tunnel, TunnelError, retryable_peer_loss
from veilroute import listen_until_stopped


def generate(directory, ca, name, role, ip=None):
    def openssl(*args, data=None):
        return subprocess.run(
            ["openssl", *args],
            cwd=directory,
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        ).stdout

    if ca == name:
        openssl(
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-noenc", "-keyout", f"{ca}.key", "-out", f"{ca}.crt",
            "-subj", f"/CN={ca}", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-days", "1",
        )
        return

    openssl(
        "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-noenc", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}",
    )
    extension = f"extendedKeyUsage={role}\n"
    if ip:
        extension += f"subjectAltName=IP:{ip}\n"
    openssl(
        "x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key",
        "-CAcreateserial", "-days", "1", "-extfile", "/dev/stdin", "-out", f"{name}.crt",
        data=extension.encode(),
    )
    return hashlib.sha256(openssl("x509", "-in", f"{name}.crt", "-outform", "DER")).hexdigest()


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is needed to generate test certificates")
class RelayTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="veilroute-pki-")
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.directory = Path(cls.tmp.name)
        cls.identities = {}
        for hub in ("entry", "middle", "service"):
            ca = f"{hub}-ca"
            generate(cls.directory, ca, ca, None)
            server_pin = generate(cls.directory, ca, hub, "serverAuth", ip="127.0.0.1")
            client_pin = generate(cls.directory, ca, f"{hub}-client", "clientAuth")
            server = {"ca": f"{ca}.crt", "cert": f"{hub}.crt", "key": f"{hub}.key"}
            layer = {
                "ca": f"{ca}.crt",
                "cert": f"{hub}-client.crt",
                "key": f"{hub}-client.key",
                "pin_sha256": server_pin,
                "verify_ip": "127.0.0.1",
            }
            cls.identities[hub] = server, bytes.fromhex(client_pin), layer
        generate(cls.directory, "entry-ca", "other-client", "clientAuth")

    async def asyncSetUp(self):
        self.cleanup = await self.enterAsyncContext(AsyncExitStack())
        self.backend_requests = []
        self.entry_bytes = bytearray()

    async def start(self, handler, hub=None):
        options = {}
        if hub:
            server, client_pin, _ = self.identities[hub]
            options = {
                "context": tls_context(server, self.directory, server=True),
                "client_pin": client_pin,
            }
        server = await self.cleanup.enter_async_context(serve(("127.0.0.1", 0), handler, **options))
        return server.sockets[0].getsockname()

    def chain(self, entry, *names):
        return Chain(
            {
                "first": dict(zip(("ip", "port"), entry)),
                "layer": [self.identities[name][2].copy() for name in names],
            },
            self.directory,
        )

    async def backend(self, reader, writer):
        request = await reader.readexactly(25)
        self.backend_requests.append(request)
        await send(writer, request[::-1])

    async def test_three_layers_and_opaque_entry(self):
        target = await self.start(self.backend)
        service = await self.start(forwarding(target), "service")
        middle = await self.start(forwarding(service), "middle")

        async def record(reader, writer):
            remote_reader, remote_writer = await asyncio.open_connection(*middle)
            try:
                await send(writer, FORWARD_READY)

                async def record_upload():
                    while chunk := await reader.read(32768):
                        self.entry_bytes.extend(chunk)
                        await send(remote_writer, chunk)

                async def download():
                    while chunk := await remote_reader.read(32768):
                        await send(writer, chunk)

                await until_either(record_upload(), download())
            finally:
                await close(remote_writer)

        entry = await self.start(record, "entry")
        marker = b"veilroute-private-request"
        async with self.chain(entry, "entry", "middle", "service").connect(FORWARD_READY) as pair:
            reader, writer = pair
            await send(writer, marker)
            self.assertEqual(await asyncio.wait_for(reader.readexactly(25), 3), marker[::-1])
        self.assertEqual(self.backend_requests, [marker])
        self.assertTrue(self.entry_bytes)
        self.assertNotIn(marker, self.entry_bytes)

    async def test_same_ca_wrong_client_is_denied(self):
        target = await self.start(self.backend)
        entry = await self.start(forwarding(target), "entry")
        layer = self.identities["entry"][2] | {"cert": "other-client.crt", "key": "other-client.key"}
        chain = Chain({"first": dict(zip(("ip", "port"), entry)), "layer": [layer]}, self.directory)
        with self.assertRaises((OSError, asyncio.IncompleteReadError)):
            async with chain.connect(FORWARD_READY):
                self.fail("Unpinned client was accepted")
        self.assertEqual(self.backend_requests, [])

    async def test_wrong_server_pin_rejects_session(self):
        target = await self.start(self.backend)
        entry = await self.start(forwarding(target), "entry")
        layer = self.identities["entry"][2] | {"pin_sha256": "00" * 32}
        chain = Chain({"first": dict(zip(("ip", "port"), entry)), "layer": [layer]}, self.directory)
        with self.assertRaisesRegex(ConnectionError, "fingerprint mismatch"):
            async with chain.connect(FORWARD_READY):
                self.fail("Unpinned server was accepted")

    async def test_relay_cannot_inject_inner_application_bytes(self):
        async def inject(reader, writer):
            await send(writer, FORWARD_READY + VPN_READY + b"forged data")
            await reader.read(32768)

        entry = await self.start(inject, "entry")
        with self.assertRaises((ssl.SSLError, ConnectionError)):
            async with self.chain(entry, "entry", "service").connect(VPN_READY):
                self.fail("Injected bytes were treated as authenticated inner data")

    async def test_wrong_authenticated_protocol_never_enables_vpn_or_retries(self):
        async def wrong_protocol(reader, writer):
            await send(writer, FORWARD_READY)
            await reader.read()

        entry = await self.start(wrong_protocol, "entry")
        tunnel = Tunnel({"interface": "vr0", "client_ip": "10.72.0.2"})
        report = Mock()
        with (
            patch.object(tunnel, "set_carrier") as carrier,
            self.assertRaisesRegex(ConnectionError, "different Veilroute protocol"),
        ):
            await asyncio.wait_for(tunnel.client(-1, self.chain(entry, "entry"), once=False, report=report), 3)
        carrier.assert_not_called()
        report.assert_not_called()


class RecoveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tunnel = Tunnel({"interface": "vr0", "client_ip": "10.72.0.2"})

    async def test_backoff_caps_resets_after_stable_session_and_preserves_trust_errors(self):
        refused, untrusted = AsyncMock(), AsyncMock()
        refused.__aenter__.side_effect = ConnectionRefusedError(errno.ECONNREFUSED, "refused")
        untrusted.__aenter__.side_effect = ssl.SSLCertVerificationError("untrusted peer")
        clock = Mock(return_value=100)
        durations = iter((2, 35))

        @asynccontextmanager
        async def connected():
            try:
                yield Mock(), Mock()
            finally:
                clock.return_value += 40  # Slow transport cleanup is outside the session.

        async def exchange(*args, **kwargs):
            clock.return_value += next(durations)
            raise asyncio.IncompleteReadError(b"partial old frame", 24)

        chain = Mock()
        chain.connect.side_effect = [refused] * 7 + [connected(), connected(), untrusted]
        with (
            patch("tunnel.asyncio.sleep", new_callable=AsyncMock) as sleep,
            patch("tunnel.monotonic", clock),
            patch("tunnel.os.read", side_effect=BlockingIOError),
            patch.object(self.tunnel, "set_carrier") as carrier,
            patch.object(self.tunnel, "exchange", exchange),
            self.assertRaises(ssl.SSLCertVerificationError),
        ):
            await self.tunnel.client(87, chain, once=False, report=Mock())
        self.assertEqual(sleep.await_args_list, [call(n) for n in (1, 2, 4, 8, 16, 30, 30, 30, 1)])
        self.assertEqual(chain.connect.call_args_list, [call(VPN_READY)] * 10)
        self.assertEqual(carrier.call_args_list, [call(87, True), call(87, False)] * 2)

    async def test_stop_during_backoff_does_not_reconnect(self):
        offline = asyncio.Event()
        refused = AsyncMock()
        refused.__aenter__.side_effect = ConnectionRefusedError()
        chain = Mock()
        chain.connect.return_value = refused
        task = asyncio.create_task(self.tunnel.client(-1, chain, once=False, report=lambda _: offline.set()))
        await asyncio.wait_for(offline.wait(), 2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        chain.connect.assert_called_once_with(VPN_READY)

    async def test_cancellation_drops_carrier_before_transport_cleanup(self):
        active = asyncio.Event()
        events = []

        @asynccontextmanager
        async def transport(ready):
            try:
                yield Mock(), Mock()
            finally:
                events.append("TLS closed")

        async def exchange(*args, **kwargs):
            active.set()
            await asyncio.Future()

        with (
            patch("tunnel.os.read", side_effect=[b"stale"] * 600 + [BlockingIOError()]) as drain,
            patch.object(self.tunnel, "set_carrier", side_effect=lambda fd, value: events.append(value)),
            patch.object(self.tunnel, "exchange", exchange),
        ):
            task = asyncio.create_task(self.tunnel.client(87, Mock(connect=transport), once=False, report=Mock()))
            await asyncio.wait_for(active.wait(), 2)
            self.assertEqual(drain.call_count, 601)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertEqual(events, [True, False, "TLS closed"])

    async def test_malformed_peer_frame_ends_session_without_retry(self):
        reader = asyncio.StreamReader()
        reader.feed_data(b"\xff\xff")
        connection = AsyncMock()
        connection.__aenter__.return_value = (reader, Mock())
        chain = Mock()
        chain.connect.return_value = connection
        left, right = socket.socketpair(type=socket.SOCK_DGRAM)
        with left, right, patch.object(self.tunnel, "set_carrier") as carrier:
            left.setblocking(False)
            fd = left.fileno()
            with self.assertRaisesRegex(ConnectionError, "Invalid VPN packet length"):
                await asyncio.wait_for(self.tunnel.client(fd, chain, once=False, report=Mock()), 2)
        self.assertEqual(carrier.call_args_list, [call(fd, True), call(fd, False)])
        chain.connect.assert_called_once_with(VPN_READY)

    async def test_fatal_device_failure_takes_priority_over_peer_loss(self):
        async def fail(error):
            raise error

        with self.assertRaises(TunnelError):
            await until_either(fail(ConnectionResetError()), fail(TunnelError(errno.ENETDOWN, "device error")),
                               retryable=retryable_peer_loss)

    async def test_device_failure_terminates_listener(self):
        bound = asyncio.get_running_loop().create_future()

        @asynccontextmanager
        async def observe(*args, **kwargs):
            async with serve(*args, **kwargs) as server:
                bound.set_result(server.sockets[0].getsockname())
                yield server

        async def broken(reader, writer):
            raise TunnelError("device unavailable")

        with patch("veilroute.serve", observe), patch("veilroute.print"):
            listener = asyncio.create_task(listen_until_stopped(("127.0.0.1", 0), broken))
            address = await asyncio.wait_for(bound, 2)
            reader, writer = await asyncio.open_connection(*address)
            try:
                with self.assertRaisesRegex(TunnelError, "device unavailable"):
                    await asyncio.wait_for(listener, 2)
                self.assertEqual(await asyncio.wait_for(reader.read(1), 2), b"")
            finally:
                await close(writer)


class PacketTests(unittest.TestCase):
    def test_checks_packet_direction_length_and_spoofed_addresses(self):
        tunnel = Tunnel({"interface": "vr0", "client_ip": "10.72.0.2"})
        client = ipaddress.IPv4Address("10.72.0.2").packed
        server = ipaddress.IPv4Address("10.72.0.1").packed
        packet = struct.pack("!BBH8x4s4s", 0x45, 0, 20, client, server)
        reply = struct.pack("!BBH8x4s4s", 0x45, 0, 20, server, client)
        self.assertTrue(tunnel.packet_allowed(packet, from_client=True))
        self.assertTrue(tunnel.packet_allowed(reply, from_client=False))
        self.assertFalse(tunnel.packet_allowed(reply, from_client=True))
        self.assertFalse(tunnel.packet_allowed(packet + b"x", from_client=True))
        self.assertFalse(tunnel.packet_allowed(b"\x65" + packet[1:], from_client=True))

    def test_rejects_non_numeric_transport_names(self):
        with self.assertRaises(ValueError):
            endpoint({"first": {"ip": "example.onion", "port": 443}}, "first")
