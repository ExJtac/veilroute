"""Onion v3 names, signed descriptors, introductions, and authenticated rendezvous."""

import base64
import hashlib
import hmac
import http.client
import re
import secrets
import struct
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from urllib.parse import urlsplit

from .circuit import Hop, Stream, path
from .crypto import CTR, P, Cursor, X25519, b64, blind, certificate, ed_verify, encap, encode64, identity_point, sha3
from .directory import RNG, Relay, line, object_after
from .http import request


@dataclass(frozen=True)
class OnionEndpoint:
    hostname: str
    port: int
    identity: bytes

    @classmethod
    def from_host(cls, host, port):
        if not host.isascii() or not 1 <= port <= 65535:
            raise ValueError("Invalid onion hostname or virtual port")
        host = host.lower().removesuffix(".")
        labels = host.split(".")
        if (len(host) > 253 or len(labels) < 2 or labels[-1] != "onion"
                or not re.fullmatch("[a-z2-7]{56}", labels[-2]) or
                any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels[:-2])):
            raise ValueError("Invalid v3 onion hostname")
        raw = base64.b32decode(labels[-2].upper())
        identity, check, version = raw[:32], raw[32:34], raw[34:]
        if version != b"\x03" or check != sha3(b".onion checksum" + identity + version)[:2]:
            raise ValueError("Invalid onion version or checksum")
        identity_point(identity)
        return cls(host, port, identity)


@dataclass(frozen=True)
class Target(OnionEndpoint):
    authority: str
    resource: str
    tls: bool

    @classmethod
    def parse(cls, url):
        if (len(url) > 8192 or not url.isascii() or "\\" in url or
                any(ord(ch) < 33 or ord(ch) > 126 for ch in url)):
            raise ValueError("Expected a printable, percent-encoded onion URL")
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not re.fullmatch(
            r"[A-Za-z0-9.-]+(?::[0-9]+)?", parts.netloc
        ):
            raise ValueError("Expected an HTTP or HTTPS v3 onion URL without user information")
        tls = parts.scheme == "https"
        port = parts.port if parts.port is not None else (443 if tls else 80)
        endpoint = OnionEndpoint.from_host(parts.hostname or "", port)
        authority = endpoint.hostname if parts.port is None else f"{endpoint.hostname}:{port}"
        resource = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        return cls(endpoint.hostname, port, endpoint.identity, authority, resource, tls)


def decrypt_layer(ciphertext, blinded, subcredential, revision, label):
    if len(ciphertext) < 48:
        raise ValueError("Truncated onion descriptor layer")
    salt, encrypted, tag = ciphertext[:16], ciphertext[16:-32], ciphertext[-32:]
    keys = hashlib.shake_256(blinded + subcredential + struct.pack("!Q", revision) +
                             salt + label).digest(80)
    if not hmac.compare_digest(tag, sha3(encap(keys[48:]) + encap(salt) + encrypted)):
        raise ValueError("Onion descriptor integrity check failed or client authorization is required")
    return CTR(keys[:32], keys[32:48]).apply(encrypted).rstrip(b"\0")


@dataclass
class Introduction:
    relay: Relay
    specs: bytes
    auth_key: bytes
    encryption_key: bytes


def introduction(section, signer, directory):
    specs = b64(section.partition(b"\n")[0])
    cursor, fields = Cursor(specs), {}
    for _ in range(cursor.number(1)):
        tag, size = cursor.number(1), cursor.number(1)
        value = cursor.take(size)
        if tag in (0, 1, 2, 3):
            if tag in fields:
                raise ValueError("Ambiguous introduction relay address or identity")
            fields[tag] = value
    cursor.end()
    relay = directory.relays.get(fields.get(2))
    if not relay or not relay.ntor_v3 or 0 not in fields:
        raise ValueError("Introduction point is absent from the authenticated directory")
    expected = dict(relay.link_specifiers())
    if any(expected.get(tag) != value for tag, value in fields.items()):
        raise ValueError("Introduction address or identity differs from the authenticated directory")
    ntor = b64(line(section, b"onion-key ntor"), 32)
    if ntor != relay.ntor:
        raise ValueError("Introduction onion key differs from the authenticated directory")
    auth = certificate(object_after(section, b"auth-key", b"ED25519 CERT"), 9, signer)
    encryption = b64(line(section, b"enc-key ntor"), 32)
    subject = certificate(object_after(section, b"enc-key-cert", b"ED25519 CERT"), 11, signer)
    u = int.from_bytes(encryption, "little")
    if u >= P or u == P-1 or (((u-1)*pow(u+1, -1, P)) % P).to_bytes(32, "little") != subject:
        raise ValueError("Introduction encryption key cross-certificate mismatch")
    return Introduction(relay, specs, auth, encryption)


def parse_descriptor(raw, blinded, subcredential, directory):
    if not raw.startswith(b"hs-descriptor 3\n"):
        raise ValueError("Invalid v3 onion descriptor")
    signature = re.search(rb"^signature ([A-Za-z0-9+/=]+)\n?\Z", raw, re.M)
    if not signature:
        raise ValueError("Missing onion descriptor signature")
    signer = certificate(object_after(raw, b"descriptor-signing-key-cert", b"ED25519 CERT"), 8, blinded)
    ed_verify(signer, b"Tor onion service descriptor sig v3" + raw[:signature.start()], b64(signature[1], 64))
    revision = int(line(raw, b"revision-counter"))
    if not 0 <= revision < 2**64 or not 30 <= int(line(raw, b"descriptor-lifetime")) <= 720:
        raise ValueError("Invalid onion descriptor revision or lifetime")
    upper = decrypt_layer(object_after(raw, b"superencrypted", b"MESSAGE"), blinded, subcredential,
                          revision, b"hsdir-superencrypted-data")
    inner = decrypt_layer(object_after(upper, b"encrypted", b"MESSAGE"), blinded, subcredential,
                          revision, b"hsdir-encrypted-data")
    if b"2" not in line(inner, b"create2-formats").split():
        raise ValueError("Onion service does not advertise the supported handshake")
    intros = []
    for section in re.split(rb"^introduction-point ", inner, flags=re.M)[1:]:
        try:
            intros.append(introduction(section, signer, directory))
        except ValueError:
            continue
    if not intros:
        raise ValueError("Descriptor has no authenticated, usable introduction point")
    RNG.shuffle(intros)
    return intros


HS = b"tor-hs-ntor-curve25519-sha3-256-1"


class Rendezvous:
    def __init__(self, intro, subcredential, *, key=None):
        self.key = X25519() if key is None else key
        self.intro = intro
        self.bx = self.key.exchange(intro.encryption_key)
        seed = self.bx + intro.auth_key + self.key.public + intro.encryption_key + HS
        keys = hashlib.shake_256(seed + HS + b":hs_key_extract" + HS + b":hs_key_expand" + subcredential).digest(64)
        self.enc_key, self.mac_key = keys[:32], keys[32:]

    def introduce(self, cookie, relay):
        header = bytes(20) + b"\x02\x00\x20" + self.intro.auth_key + b"\0"
        plain = cookie + b"\x00\x01\x00\x20" + relay.ntor + relay.specs()
        size = 490 - len(header) - 64
        if len(plain) > size:
            raise ValueError("Rendezvous link specifiers exceed the introduction cell")
        message = header + self.key.public + CTR(self.enc_key).apply(plain.ljust(size, b"\0"))
        return message + sha3(encap(self.mac_key) + message)

    def finish(self, reply):
        if len(reply) < 64:
            raise ValueError("Invalid rendezvous handshake length")
        # Legacy rendezvous points forward a 148-byte field. Only Y and AUTH are meaningful.
        y, auth = reply[:32], reply[32:64]
        a, b, x = self.intro.auth_key, self.intro.encryption_key, self.key.public
        secret = self.key.exchange(y) + self.bx + a + b + x + y + HS
        seed = sha3(encap(secret) + HS + b":hs_key_extract")
        verify = sha3(encap(secret) + HS + b":hs_verify")
        auth_input = verify + a + b + y + x + HS + b"Server"
        if not hmac.compare_digest(auth, sha3(encap(auth_input) + HS + b":hs_mac")):
            raise ValueError("Onion service rendezvous authentication failed")
        return hashlib.shake_256(seed + HS + b":hs_key_expand").digest(128)


def fetch_descriptor(link, directory, target):
    blinded, subcredential = blind(target.identity, *directory.time_period())
    query = f"GET /tor/hs/3/{encode64(blinded)} HTTP/1.0\r\n\r\n".encode()
    error = None
    for hsdir in directory.hsdirs(blinded):
        if not hsdir.ntor_v3:
            continue
        try:
            with path(link, directory, hsdir) as circuit:
                raw = request(Stream(circuit), query, 64 << 10)
            return parse_descriptor(raw, blinded, subcredential, directory), subcredential
        except (OSError, ValueError, http.client.HTTPException) as failure:
            error = failure
            link.remaining()
    raise ConnectionError(f"Could not authenticate the onion descriptor: {error}")


@contextmanager
def open_service(link, directory, target, notify):
    intros, subcredential = fetch_descriptor(link, directory, target)
    notify("Authenticated onion descriptor")
    last_error = None
    for intro in intros:
        if intro.relay.identity == link.guard.identity:
            continue
        rendezvous = directory.choose("end", (link.guard, intro.relay))
        with ExitStack() as resources:
            try:
                circuit = resources.enter_context(path(link, directory, rendezvous, excluded=(intro.relay,), rendezvous=True))
                cookie = secrets.token_bytes(20)
                circuit.send(33, 0, cookie)
                circuit.expect(39)
                handshake = Rendezvous(intro, subcredential)
                with path(link, directory, intro.relay, intro.specs, excluded=(rendezvous,)) as intro_circuit:
                    intro_circuit.send(34, 0, handshake.introduce(cookie, rendezvous))
                    ack = intro_circuit.expect(40)
                    if len(ack) < 3 or ack[:2] != b"\0\0":
                        raise ConnectionError("Onion introduction point declined the request")
                circuit.hops.append(Hop(handshake.finish(circuit.expect(37)), service=True))
            except (OSError, ValueError) as failure:
                last_error = failure
                link.remaining()
                continue
            notify("Authenticated onion service rendezvous")
            # Once authenticated, stream and application failures must never replay the request.
            with closing(Stream(circuit, target.port)) as stream:
                yield stream
            return
    raise ConnectionError(f"Unable to complete the onion request: {last_error or 'no independent introduction point'}")
