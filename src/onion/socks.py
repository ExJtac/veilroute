"""Loopback SOCKS5 CONNECT for authenticated v3 onion streams."""

import http.client
import select
import socket
import socketserver
import sqlite3
import struct
import time
from threading import BoundedSemaphore

from .client import OnionClient, notify
from .service import OnionEndpoint


MAX_CLIENTS = 8
IDLE_TIMEOUT = 300


def reply(sock, status):
    # There is no destination-facing local IP to expose at a rendezvous.
    sock.sendall(bytes((5, status)) + b"\0\x01" + bytes(6))


def negotiate(sock):
    deadline = time.monotonic() + 10

    def read(size):
        data = bytearray()
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("SOCKS negotiation timed out")
            sock.settimeout(remaining)
            chunk = sock.recv(size - len(data))
            if not chunk:
                raise ConnectionError("Local client disconnected")
            data.extend(chunk)
        return bytes(data)

    version, count = read(2)
    if version != 5:
        return None
    if 0 not in read(count):
        sock.sendall(b"\x05\xff")
        return None
    sock.sendall(b"\x05\x00")
    version, command, reserved, address_type = read(4)
    if version != 5 or reserved:
        reply(sock, 1)
        return None
    if address_type == 3:
        size = read(1)[0]
    elif address_type in (1, 4):
        size = 4 if address_type == 1 else 16
    else:
        reply(sock, 8)
        return None
    address, port = read(size), int.from_bytes(read(2), "big")
    if command != 1:
        reply(sock, 7)
        return None
    if address_type != 3:
        reply(sock, 8)
        return None
    try:
        return OnionEndpoint.from_host(address.decode("ascii"), port)
    except ValueError:
        reply(sock, 2)
        return None


def bridge(local, stream, check_network=None):
    """One owner drives both directions of the TLS channel and its cipher state."""
    circuit = stream.circuit
    link = circuit.link
    guard = link.sock
    local.setblocking(False)
    pending = b""
    link.deadline = time.monotonic() + IDLE_TIMEOUT
    next_check = time.monotonic() + 1
    while True:
        timeout = link.remaining()
        if check_network is not None:
            now = time.monotonic()
            if now >= next_check:
                try:
                    check_network()
                except (OSError, ValueError):
                    link.close()
                    raise
                next_check = now + 1
            timeout = min(timeout, next_check - now)
        readers = [local] if stream.writable_bytes else []
        buffered = False
        if not pending:
            readers.append(guard)
            buffered = bool(link.pending[circuit.id] or guard.pending())
        readable, writable, _ = select.select(readers, [local] if pending else [], [], 0 if buffered else timeout)
        if local in writable:
            try:
                sent = local.send(pending)
            except BlockingIOError:
                sent = 0
            if sent:
                pending = pending[sent:]
                link.deadline = time.monotonic() + IDLE_TIMEOUT
        if buffered or guard in readable:
            data = stream.poll()
            if data == b"":
                return
            if data:
                pending = data  # At most one relay payload waits for the application.
        if local in readable:
            try:
                data = local.recv(min(stream.writable_bytes, 16 << 10))
            except BlockingIOError:
                continue
            if not data:
                return
            stream.sendall(data)
            link.deadline = time.monotonic() + IDLE_TIMEOUT


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        success_started = False
        target = None
        try:
            target = negotiate(self.request)
            if target is None:
                return
            with self.server.connect_onion(target) as stream:
                success_started = True
                reply(self.request, 0)
                bridge(self.request, stream, self.server.check_network)
        except (OSError, ValueError, sqlite3.Error, http.client.HTTPException) as failure:
            if success_started:
                # An authentication or transport failure is not a clean application EOF.
                self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                self.request.close()
            elif target is not None:
                status = 1
                if isinstance(failure, ConnectionRefusedError):
                    status = 5
                elif isinstance(failure, TimeoutError):
                    status = 6
                try:
                    reply(self.request, status)
                except OSError:
                    pass


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port, connect_onion, *, check_network=None):
        if not 0 <= port <= 65535:
            raise ValueError("SOCKS listener port must be between 0 and 65535")
        self.connect_onion = connect_onion
        self.check_network = check_network
        self.slots = BoundedSemaphore(MAX_CLIENTS)
        super().__init__(("127.0.0.1", port), Handler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


def run(args):
    client = OnionClient(args)
    client.check_network()
    check_network = client.check_network if client.interface is not None else None
    with Server(args.port, client.connect, check_network=check_network) as server:
        notify(f"Onion SOCKS5 listening on 127.0.0.1:{server.server_address[1]}")
        server.serve_forever()
    return 0
