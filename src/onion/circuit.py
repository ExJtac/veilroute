"""Authenticated Tor channels, ntor-v3 circuits, and single application streams."""

import hashlib
import hmac
import ipaddress
import secrets
import socket
import ssl
import struct
import time
from collections import deque
from contextlib import contextmanager

from .crypto import CTR, Cursor, X25519, certificate, encap, sha3


NTOR = b"ntor3-curve25519-sha3_256-1"
VERIFY = encap(b"circuit extend")
CELL_SIZE = 509
PAYLOAD = 498


class Ntor:
    def __init__(self, relay):
        self.relay = relay
        self.key = X25519()
        self.bx = self.key.exchange(relay.ntor)
        identity, x, b = relay.ed, self.key.public, relay.ntor
        seed = self.bx + identity + x + b + NTOR + VERIFY
        keys = hashlib.shake_256(encap(NTOR+b":kdf_phase1") + seed).digest(64)
        extensions = CTR(keys[:32]).apply(b"\0")
        message = identity + b + x + extensions
        self.mac = sha3(encap(NTOR+b":msg_mac") + encap(keys[32:]) + message)
        self.message = message + self.mac

    def finish(self, reply):
        if len(reply) < 65:
            raise ValueError("Short ntor-v3 reply")
        y, auth, encrypted = reply[:32], reply[32:64], reply[64:]
        identity, b, x = self.relay.ed, self.relay.ntor, self.key.public
        secret = self.key.exchange(y) + self.bx + identity + b + x + y + NTOR + VERIFY
        verify = sha3(encap(NTOR+b":verify") + secret)
        expected = sha3(encap(NTOR+b":auth_final") + verify + identity + b + y + x +
                        self.mac + encap(encrypted) + NTOR + b"Server")
        if not hmac.compare_digest(auth, expected):
            raise ValueError("Relay ntor-v3 authentication failed")
        seed = sha3(encap(NTOR+b":key_seed") + secret)
        keys = hashlib.shake_256(encap(NTOR+b":kdf_final") + seed).digest(32 + 72)
        fields = Cursor(CTR(keys[:32]).apply(encrypted))
        for _ in range(fields.number(1)):
            tag, size = fields.number(1), fields.number(1)
            fields.take(size)
            if tag in (1, 2, 3):
                raise ValueError("Relay enabled an unrequested circuit extension")
        fields.end()
        return Hop(keys[32:])


class Hop:
    def __init__(self, material, service=False):
        digest = hashlib.sha3_256 if service else hashlib.sha1
        width, keylen = (32, 32) if service else (20, 16)
        fields = Cursor(material)
        self.forward_hash = digest(fields.take(width))
        self.backward_hash = digest(fields.take(width))
        self.encrypt = CTR(fields.take(keylen))
        self.decrypt = CTR(fields.take(keylen))
        fields.end()


class Link:
    def __init__(self, guard, deadline):
        self.guard = guard
        self.deadline = deadline
        self.pending = {}
        self.broken = False
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            raw.settimeout(min(10, self.remaining()))
            raw.connect((guard.ip, guard.port))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = False
            # Tor authenticates the TLS leaf against the consensus Ed25519 identity in CERTS.
            ctx.verify_mode = ssl.CERT_NONE
            ctx.options |= ssl.OP_NO_TICKET
            self.sock = ctx.wrap_socket(raw)
            try:
                self.handshake()
            except BaseException:
                self.sock.close()
                raise
        finally:
            raw.close()

    def remaining(self):
        if self.broken:
            raise ConnectionError("Tor guard channel closed")
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("Onion request deadline exceeded")
        return left

    def read(self, size):
        out = bytearray()
        try:
            while len(out) < size:
                self.sock.settimeout(min(30, self.remaining()))
                chunk = self.sock.recv(size-len(out))
                if not chunk:
                    raise ConnectionError("Tor guard disconnected")
                out.extend(chunk)
        except OSError:
            self.broken = True
            raise
        return bytes(out)

    def cell(self):
        cid, cmd = struct.unpack("!IB", self.read(5))
        size = int.from_bytes(self.read(2), "big") if cmd >= 128 or cmd == 7 else CELL_SIZE
        return cid, cmd, self.read(size)

    def send_cell(self, cid, cmd, data):
        if len(data) > CELL_SIZE:
            raise ValueError("Tor cell is too large")
        try:
            self.sock.settimeout(min(30, self.remaining()))
            self.sock.sendall(struct.pack("!IB", cid, cmd) + data.ljust(CELL_SIZE, b"\0"))
        except OSError:
            self.broken = True
            raise

    def handshake(self):
        self.sock.sendall(struct.pack("!HBHHH", 0, 7, 4, 4, 5))
        cid, cmd, length = struct.unpack("!HBH", self.read(5))
        if cid or cmd != 7 or not length or length % 2:
            raise ValueError("Invalid Tor channel version negotiation")
        versions = {v for v, in struct.iter_unpack("!H", self.read(length))}
        if not versions.intersection({4, 5}):
            raise ValueError("Incompatible Tor link protocol")
        certified = False
        while True:
            cid, cmd, data = self.cell()
            if cid != 0:
                raise ValueError("Circuit cell before authenticated Tor channel")
            if cmd == 129 and not certified:
                fields, certs = Cursor(data), {}
                for _ in range(fields.number(1)):
                    tag, size = fields.number(1), fields.number(2)
                    if tag in certs:
                        raise ValueError("Duplicate Tor channel certificate")
                    certs[tag] = fields.take(size)
                fields.end()
                if 4 not in certs or 5 not in certs:
                    raise ValueError("Missing Tor channel certificates")
                signer = certificate(certs[4], 4, self.guard.ed)
                leaf = certificate(certs[5], 5, signer, (1, 3), require_signer=False)
                if leaf != hashlib.sha256(self.sock.getpeercert(binary_form=True)).digest():
                    raise ValueError("Tor relay identity does not authenticate its TLS channel")
                certified = True
            elif cmd == 8 and certified:
                addr = ipaddress.IPv4Address(self.guard.ip).packed
                self.send_cell(0, 8, bytes(4) + b"\x04\x04" + addr + b"\0")
                return
            elif cmd not in (0, 128, 130):
                raise ValueError("Unexpected Tor channel handshake cell")

    def dispatch(self):
        target, cmd, data = self.cell()
        queue = self.pending.get(target)
        if queue is not None:
            if len(queue) >= 1024:
                raise ValueError("Too many queued circuit cells")
            queue.append((cmd, data))

    def receive(self, cid):
        queue = self.pending[cid]
        while not queue:
            self.dispatch()
        return queue.popleft()

    def close(self):
        self.broken = True
        self.sock.close()


class Circuit:
    def __init__(self, link, window=1000):
        self.link = link
        self.window = max(100, min(1000, window))
        self.id = secrets.randbits(31) | 0x80000000
        while self.id in link.pending:
            self.id = secrets.randbits(31) | 0x80000000
        link.pending[self.id] = deque()
        self.hops = []

    def extend(self, relay, specs=None):
        ntor = Ntor(relay)
        request = struct.pack("!HH", 3, len(ntor.message)) + ntor.message
        if self.hops:
            self.send(14, 0, (relay.specs() if specs is None else specs) + request, early=True)
            reply = self.expect(15)
        else:
            self.link.send_cell(self.id, 10, request)
            cmd, reply = self.link.receive(self.id)
            if cmd != 11:
                raise ConnectionError("Guard rejected circuit creation")
        fields = Cursor(reply)
        self.hops.append(ntor.finish(fields.take(fields.number(2))))

    def send(self, command, stream, data, *, early=False):
        padding = PAYLOAD - len(data)
        if padding < 0:
            raise ValueError("Relay message is too large")
        body = (struct.pack("!BHH4sH", command, 0, stream, bytes(4), len(data)) + data +
                bytes(min(4, padding)) + secrets.token_bytes(max(0, padding-4)))
        hop = self.hops[-1]
        hop.forward_hash.update(body)
        body = body[:5] + hop.forward_hash.digest()[:4] + body[9:]
        for layer in reversed(self.hops):
            body = layer.encrypt.apply(body)
        self.link.send_cell(self.id, 9 if early else 3, body)

    def poll(self):
        """Consume at most one channel cell so padding cannot stall a local writer."""
        queue = self.link.pending[self.id]
        if not queue:
            self.link.dispatch()
            if not queue:
                return None
        cmd, body = queue.popleft()
        if cmd == 4:
            raise ConnectionError("Tor relay closed the circuit")
        if cmd != 3:
            raise ValueError("Unexpected Tor circuit cell")
        for index, hop in enumerate(self.hops):
            body = hop.decrypt.apply(body)
            if body[1:3] != b"\0\0":
                continue
            digest = hop.backward_hash.copy()
            digest.update(body[:5] + bytes(4) + body[9:])
            if not hmac.compare_digest(body[5:9], digest.digest()[:4]):
                continue
            hop.backward_hash = digest
            kind = body[0]
            if kind == 10:  # DROP, including circuit padding
                return None
            if index != len(self.hops)-1:
                raise ConnectionError("Unexpected message from an intermediate relay")
            stream = int.from_bytes(body[3:5], "big")
            length = int.from_bytes(body[9:11], "big")
            if length > PAYLOAD:
                raise ValueError("Invalid Tor relay message length")
            return kind, stream, body[11:11+length]
        raise ValueError("Tor relay cell failed integrity verification")

    def next(self):
        while (message := self.poll()) is None:
            pass
        return message

    def expect(self, expected, stream=0):
        cmd, sid, payload = self.next()
        if (cmd, sid) != (expected, stream):
            raise ConnectionError(f"Expected Tor message {expected}, received {cmd}")
        return payload

    def close(self):
        self.link.pending.pop(self.id, None)
        try:
            self.link.send_cell(self.id, 4, b"\0")
        except OSError:
            pass


@contextmanager
def path(link, directory, destination, specs=None, *, excluded=(), rendezvous=False):
    guard = link.guard
    if guard.identity == destination.identity or guard.ed == destination.ed:
        raise ValueError("Circuit endpoint conflicts with the selected guard")
    endpoints = (guard, destination, *excluded)
    vanguards = [v for v in directory.vanguards
                 if all(v.identity != r.identity and v.ed != r.ed for r in endpoints)]
    if not vanguards:
        raise ValueError("No layer-two guard is available for this circuit")
    vanguard = secrets.choice(vanguards)
    circuit = Circuit(link, directory.params.get("circwindow", 1000))
    try:
        circuit.extend(guard)
        circuit.extend(vanguard)
        if not rendezvous:
            circuit.extend(directory.choose("middle", (*endpoints, vanguard)))
        circuit.extend(destination, specs)
        yield circuit
    finally:
        circuit.close()


class Stream:
    """One bidirectional stream per circuit, using Tor's fixed-window flow control."""

    def __init__(self, circuit, port=None):
        self.circuit = circuit
        self.id = 1
        self.sent = 0
        self.received = 0
        self.ended = False
        self.stream_credit = 500
        self.circuit_credit = circuit.window
        self.checkpoints = deque()
        self.pad_position = secrets.randbelow(100)
        if port is None:
            circuit.send(13, self.id, b"")  # BEGIN_DIR
        else:
            # The rendezvous service is already authenticated. Never send its name to an exit.
            circuit.send(1, self.id, f":{port}".encode() + b"\0")
        command, stream_id, payload = circuit.next()
        if (command, stream_id) == (3, self.id):
            if port is None:
                raise ConnectionError("Tor relay declined the directory stream")
            if payload[:1] == b"\x03":
                raise ConnectionRefusedError(f"Onion service declined virtual port {port}")
            if payload[:1] == b"\x07":
                raise TimeoutError("Onion service timed out opening the requested virtual port")
            raise ConnectionError("Onion service could not open the requested virtual port")
        if (command, stream_id) != (4, self.id):
            raise ConnectionError("Unexpected reply while opening the Tor stream")

    @property
    def writable_bytes(self):
        # Reserve space for four zero bytes and a fresh unpredictable pad.
        return min(self.stream_credit, self.circuit_credit) * (PAYLOAD - 24)

    def sendall(self, data):
        pos = 0
        while pos < len(data):
            if self.ended or not self.writable_bytes:
                raise ConnectionError("No Tor stream send credit")
            width = PAYLOAD - 24 if self.sent % 100 == self.pad_position else PAYLOAD
            self.circuit.send(2, self.id, data[pos:pos+width])
            pos += width
            self.sent += 1
            self.stream_credit -= 1
            self.circuit_credit -= 1
            if self.sent % 100 == 0:
                self.checkpoints.append(self.circuit.hops[-1].forward_hash.digest()[:20])
                self.pad_position = secrets.randbelow(100)

    def acknowledge(self, sid, data):
        if sid == self.id and self.stream_credit <= 450:
            self.stream_credit += 50
            return
        if sid == 0 and self.checkpoints and len(data) >= 23:
            size = int.from_bytes(data[1:3], "big")
            if (data[0] == 1 and 20 <= size <= len(data)-3
                    and hmac.compare_digest(data[3:23], self.checkpoints[0])):
                self.checkpoints.popleft()
                self.circuit_credit += 100
                return
        raise ValueError("Unsolicited or invalid Tor flow-control acknowledgement")

    def poll(self):
        if self.ended:
            return b""
        message = self.circuit.poll()
        if message is None:
            return None
        cmd, sid, data = message
        if cmd == 5:
            self.acknowledge(sid, data)
            return None
        if cmd == 3 and sid == self.id:
            self.ended = True
            if data[:1] != b"\x06":
                raise ConnectionError("Onion stream closed before normal completion")
            return b""
        if cmd != 2 or sid != self.id:
            raise ConnectionError("Unexpected message on the onion stream")
        self.received += 1
        if self.received % 100 == 0:
            digest = self.circuit.hops[-1].backward_hash.digest()[:20]
            self.circuit.send(5, 0, b"\x01\x00\x14" + digest)
        if self.received % 50 == 0:
            self.circuit.send(5, self.id, b"")
        return data or None

    def receive(self):
        while (data := self.poll()) is None:
            pass
        return data

    def close(self):
        if not self.ended:
            self.ended = True
            try:
                self.circuit.send(3, self.id, b"\x01")
            except OSError:
                pass  # The owner also destroys the circuit when the channel is usable.
