"""Authenticated streams and fixed next-hop forwarding."""

import asyncio
import hashlib
import hmac
import ipaddress
import re
import socket
import ssl
import sys
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path


FORWARD_READY = b"VRF1"
VPN_READY = b"VRV1"
TIMEOUT = 10
CHUNK = 32_768
MAX_STREAMS = 32


def address(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("Addresses must be numeric IP addresses")
    return str(ipaddress.ip_address(value))


def endpoint(settings, field):
    entry = settings[field]
    if not isinstance(entry, dict):
        raise ValueError(f"{field} must contain an ip and port")
    port = entry["port"]
    if type(port) is not int or not 1 <= port <= 65_535:
        raise ValueError(f"{field}.port must be an integer from 1 to 65535")
    return address(entry["ip"]), port


def tls_context(settings, directory, server=False):
    protocol = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    context = ssl.SSLContext(protocol)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.options |= ssl.OP_NO_TICKET
    if server:
        context.num_tickets = 0
    context.load_verify_locations(cafile=directory / settings["ca"])
    context.load_cert_chain(
        directory / settings["cert"],
        directory / settings["key"],
        password=lambda: b"",
    )
    return context


def fingerprint(settings, field):
    value = settings[field]
    if not isinstance(value, str) or not re.fullmatch("[0-9a-fA-F]{64}", value):
        raise ValueError(f"{field} must be a 64-digit certificate fingerprint")
    return bytes.fromhex(value)


def pinned(writer, expected):
    certificate = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    return hmac.compare_digest(hashlib.sha256(certificate).digest(), expected)


def watch_tcp_peer(writer):
    """Let the kernel detect a silent peer on each actual network hop."""
    sock = writer.get_extra_info("socket")
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    if sys.platform == "linux":
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 15)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 5)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, 30_000)


@dataclass(frozen=True)
class Layer:
    verify_ip: str
    fingerprint: bytes
    context: ssl.SSLContext


class Chain:
    def __init__(self, settings, directory: Path):
        self.first = endpoint(settings, "first")
        entries = settings["layer"]
        if not isinstance(entries, list) or not 1 <= len(entries) <= 4:
            raise ValueError("Specify between one and four TLS layers")
        self.layers = tuple(
            Layer(
                address(entry["verify_ip"]),
                fingerprint(entry, "pin_sha256"),
                tls_context(entry, directory),
            )
            for entry in entries
        )

    @asynccontextmanager
    async def connect(self, final_ready):
        async with AsyncExitStack() as cleanup:
            lower = None
            for index, layer in enumerate(self.layers):
                options = {"ssl": layer.context, "server_hostname": layer.verify_ip}
                async with asyncio.timeout(TIMEOUT):
                    if lower is None:
                        reader, writer = await asyncio.open_connection(*self.first, **options)
                    else:
                        reader, writer = await wrap(lower, options, cleanup)
                cleanup.push_async_callback(close, writer)
                if not pinned(writer, layer.fingerprint):
                    raise ConnectionError("TLS peer certificate fingerprint mismatch")
                if index == 0:
                    watch_tcp_peer(writer)
                async with asyncio.timeout(TIMEOUT):
                    expected = final_ready if index == len(self.layers) - 1 else FORWARD_READY
                    if await reader.readexactly(len(expected)) != expected:
                        raise ConnectionError("TLS peer is serving a different Veilroute protocol")
                lower = reader, writer
            yield lower


async def wrap(lower, options, cleanup):
    # A fresh TLS decoder sees every byte from the lower stream, including buffered bytes.
    # A relay cannot insert pre-handshake bytes into the next layer's application reader.
    near, far = socket.socketpair()
    try:
        bridge = await asyncio.open_connection(sock=near)
    except BaseException:
        near.close()
        far.close()
        raise
    cleanup.push_async_callback(close, bridge[1])

    async def shuttle():
        try:
            await duplex(lower, bridge)
        finally:
            await close(bridge[1])

    async def stop(task):
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    cleanup.push_async_callback(stop, asyncio.create_task(shuttle()))
    try:
        return await asyncio.open_connection(sock=far, **options)
    except BaseException:
        far.close()
        raise


async def close(writer):
    writer.close()
    try:
        async with asyncio.timeout(2):
            await writer.wait_closed()
    except OSError:
        writer.transport.abort()


async def send(writer, payload):
    writer.write(payload)
    await writer.drain()


async def duplex(left, right):
    async def copy(reader, writer):
        while chunk := await reader.read(CHUNK):
            await send(writer, chunk)

    await until_either(copy(left[0], right[1]), copy(right[0], left[1]))


async def until_either(*directions, retryable=None):
    tasks = [asyncio.create_task(direction) for direction in directions]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if retryable is not None:
            # An accompanying socket reset must not hide a fatal packet or device error.
            for task in done:
                failure = None if task.cancelled() else task.exception()
                if failure is not None and not retryable(failure):
                    raise failure
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@asynccontextmanager
async def serve(listen, handler, context=None, client_pin=None, limit=MAX_STREAMS):
    active = set()
    closing = False

    async def accept(reader, writer):
        if closing or len(active) >= limit:
            writer.transport.abort()
            return
        if client_pin is not None and not pinned(writer, client_pin):
            writer.transport.abort()
            return
        task = asyncio.current_task()
        active.add(task)
        try:
            if context is not None:
                watch_tcp_peer(writer)
            await handler(reader, writer)
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                await close(writer)
            finally:
                active.remove(task)

    options = {"ssl": context, "ssl_handshake_timeout": TIMEOUT} if context else {}
    server = await asyncio.start_server(accept, *listen, backlog=32, **options)
    try:
        yield server
    finally:
        closing = True
        server.close()
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)
        await server.wait_closed()


def forwarding(next_hop):
    async def handle(reader, writer):
        async with asyncio.timeout(TIMEOUT):
            upstream = await asyncio.open_connection(*next_hop)
        try:
            watch_tcp_peer(upstream[1])
            await send(writer, FORWARD_READY)
            await duplex((reader, writer), upstream)
        finally:
            await close(upstream[1])

    return handle


def proxying(chain):
    async def handle(reader, writer):
        async with chain.connect(FORWARD_READY) as remote:
            await duplex((reader, writer), remote)

    return handle
