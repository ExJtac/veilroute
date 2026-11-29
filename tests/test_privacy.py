import asyncio
import hashlib
import ipaddress
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import AsyncExitStack
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from transport import (
    FORWARD_READY, VPN_READY, Chain, close, endpoint, forwarding, send, serve, tls_context,
    until_either,
)
from tunnel import Tunnel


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
