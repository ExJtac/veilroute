"""Authenticate the public Tor directory and choose relays from its signed data."""

import bisect
import hashlib
import hmac
import http.client
import ipaddress
import os
import re
import secrets
import sqlite3
import stat
import struct
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .crypto import Cursor, b64, encode64, sha3


# Tor directory authority identity-key fingerprints and public directory addresses.
# Source: tpo/core/tor, src/app/config/auth_dirs.inc, November 2026.
AUTHORITIES = {
    "F533C81CEF0BC0267857C99B2F471ADF249FA232": ("128.31.0.39", 9231),
    "2F3DF9CA0E5D36F2685A2DA67184EB8DCB8CBA8C": ("217.196.147.77", 80),
    "E8A9C45EDE6D711294FADF8E7951F4DE6CA56B58": ("45.66.35.11", 80),
    "ED03BB616EB2F60BEC80151114BB25CEF515B226": ("131.188.40.189", 80),
    "0232AF901C31A04EE9848595AF9BB7620D4C5B2E": ("193.23.244.244", 80),
    "49015F787433103580E3B66A1707A00E60F2D15B": ("91.223.231.13", 443),
    "23D15D965BC35114467363C165C4F724B64B4F66": ("199.58.81.140", 80),
    "70849B868D606BAECFB6128C5E3D782029AA394F": ("216.218.219.41", 80),
    "E30CF7B3DFA63FBDC5FC9E46EC75C543AB6D7403": ("204.13.164.118", 80),
}
RNG = secrets.SystemRandom()
CLIENT_CAPABILITIES = {b"Cons": {2}, b"Desc": {2}, b"FlowCtrl": {1}, b"Link": {4, 5},
                       b"Microdesc": {2}, b"Relay": {2, 3, 4}, b"HSDir": {2},
                       b"HSIntro": {4}, b"HSRend": {2}, b"DirCache": {2}}


def capabilities(value):
    result = {}
    for field in value.split():
        name, ranges = field.split(b"=", 1)
        if not name.isalnum() or name in result:
            raise ValueError("Invalid Tor subprotocol name")
        versions = set()
        for item in ranges.split(b","):
            if not re.fullmatch(rb"[0-9]{1,2}(-[0-9]{1,2})?", item):
                raise ValueError("Invalid Tor subprotocol version")
            first, _, last = item.partition(b"-")
            low, high = int(first), int(last or first)
            if not 1 <= low <= high <= 63:
                raise ValueError("Invalid Tor subprotocol range")
            versions.update(range(low, high + 1))
        result[name] = versions
    return result


def line(data, keyword):
    values = re.findall(rb"^" + re.escape(keyword) + rb" ([^\n]*)$", data, re.M)
    if len(values) != 1:
        raise ValueError("Missing or duplicate Tor field " + keyword.decode())
    return values[0]


def object_after(data, keyword, label):
    pattern = (rb"^" + re.escape(keyword) + rb"\n-----BEGIN " + label +
               rb"-----\n([A-Za-z0-9+/=\n]+?)\n-----END " + label + rb"-----$")
    matches = re.findall(pattern, data, re.M)
    if len(matches) != 1:
        raise ValueError("Invalid Tor object " + keyword.decode())
    return b64(matches[0].replace(b"\n", b""))


def timestamp(value):
    return int(datetime.strptime(value.decode(), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())


def der_field(cursor, tag):
    if cursor.number(1) != tag:
        raise ValueError("Malformed directory authority RSA key")
    length = cursor.number(1)
    if length & 128:
        count = length & 127
        if not 1 <= count <= 3:
            raise ValueError("Invalid RSA key field length")
        length = cursor.number(count)
    return cursor.take(length)


def rsa_key(der):
    cursor = Cursor(der)
    fields = Cursor(der_field(cursor, 0x30))
    cursor.end()
    n, e = (int.from_bytes(der_field(fields, 2), "big") for _ in range(2))
    fields.end()
    if not 1024 <= n.bit_length() <= 4096 or not 3 <= e <= 2**32 or e % 2 == 0:
        raise ValueError("Invalid directory authority RSA parameters")
    return n, e


def rsa_signature(key, signature, digest):
    n, e = key
    size = (n.bit_length() + 7) // 8
    value = int.from_bytes(signature, "big")
    if len(signature) != size or value >= n:
        return False
    # Tor directory signatures use the raw digest inside PKCS #1 v1.5 padding.
    expected = b"\0\x01" + b"\xff" * (size - len(digest) - 3) + b"\0" + digest
    return hmac.compare_digest(pow(value, e, n).to_bytes(size, "big"), expected)


def authority_keys(document, now, trusted):
    keys = {}
    for cert in re.split(rb"(?=^dir-key-certificate-version )", document, flags=re.M):
        if not cert.startswith(b"dir-key-certificate-version 3\n"):
            continue
        identity = line(cert, b"fingerprint").decode("ascii")
        if identity not in trusted:
            continue
        if not timestamp(line(cert, b"dir-key-published")) <= now < timestamp(line(cert, b"dir-key-expires")):
            continue
        master = object_after(cert, b"dir-identity-key", b"RSA PUBLIC KEY")
        if hashlib.sha1(master).hexdigest().upper() != identity:
            continue
        body = cert[:cert.index(b"\ndir-key-certification\n") + len(b"\ndir-key-certification\n")]
        sig = object_after(cert, b"dir-key-certification", b"SIGNATURE")
        if not rsa_signature(rsa_key(master), sig, hashlib.sha1(body).digest()):
            continue
        signer = object_after(cert, b"dir-signing-key", b"RSA PUBLIC KEY")
        public = rsa_key(signer)
        cross = object_after(cert, b"dir-key-crosscert", b"ID SIGNATURE")
        if rsa_signature(public, cross, bytes.fromhex(identity)):
            keys[identity, hashlib.sha1(signer).hexdigest().upper()] = public
    return keys


def verify_consensus(document, certs, now, trusted=AUTHORITIES):
    if not document.startswith(b"network-status-version 3 microdesc\nvote-status consensus\n"):
        raise ValueError("Expected a microdescriptor consensus")
    valid, fresh, until = (timestamp(line(document, field)) for field in
                           (b"valid-after", b"fresh-until", b"valid-until"))
    if not valid < fresh < until or not valid <= now < until:
        raise ValueError("Tor directory consensus is outside its validity period")
    marker = b"\ndirectory-signature "
    start = document.index(marker) + len(marker)
    signed = hashlib.sha256(document[:start]).digest()
    keys = authority_keys(certs, now, trusted)
    votes = set()
    for identity, signer, sig in re.findall(
        rb"^directory-signature sha256 ([0-9A-F]{40}) ([0-9A-F]{40})\n"
        rb"-----BEGIN SIGNATURE-----\n([A-Za-z0-9+/=\n]+?)\n-----END SIGNATURE-----$",
        document[start-len(marker):], re.M,
    ):
        key = keys.get((identity.decode(), signer.decode()))
        if key and rsa_signature(key, b64(sig.replace(b"\n", b"")), signed):
            votes.add(identity)
    if len(votes) <= len(trusted) // 2:
        raise ValueError("Tor directory lacks a majority of trusted authority signatures")
    return valid, fresh, until


def fetch(peer, path, limit):
    # All bootstrap connections use literal, published addresses. No environment proxies or redirects.
    with closing(http.client.HTTPConnection(*peer, timeout=8)) as connection:
        connection.request("GET", path, headers={"Accept-Encoding": "deflate", "Connection": "close"})
        response = connection.getresponse()
        if response.status != 200:
            raise OSError(f"Public directory returned HTTP {response.status}")
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Directory download exceeds its resource limit")
        encoding = response.getheader("Content-Encoding", "identity").lower()
        if encoding == "identity":
            return data
        if encoding != "deflate":
            raise ValueError("Unrequested directory content encoding")
        decoder = zlib.decompressobj()
        result = decoder.decompress(data, limit + 1)
        if len(result) > limit or not decoder.eof or decoder.unused_data:
            raise ValueError("Truncated or oversized compressed directory")
        return result


@dataclass
class Relay:
    identity: bytes
    ip: str
    port: int
    digest: bytes
    flags: frozenset
    bandwidth: int
    ipv6: tuple | None
    ntor_v3: bool
    ed: bytes = b""
    ntor: bytes = b""
    family: set = field(default_factory=set)
    families: set = field(default_factory=set)

    def eligible(self, role):
        if not (self.ntor_v3 and self.ed and {b"Running", b"Valid", b"Fast", b"Stable"} <= self.flags):
            return False
        if self.flags.intersection({b"BadExit", b"Sybil", b"StaleDesc", b"NoEdConsensus"}):
            return False
        return ((role != "guard" or b"Guard" in self.flags)
                and (role == "middle" or b"MiddleOnly" not in self.flags))

    def hydrate(self, raw):
        self.ed = b64(line(raw, b"id ed25519"), 32)
        self.ntor = b64(line(raw, b"ntor-onion-key"), 32)
        self.family = {bytes.fromhex(s.decode()) for s in
                       re.findall(rb"\$([A-Fa-f0-9]{40})", b" ".join(re.findall(rb"^family (.+)$", raw, re.M)))}
        self.families = set(b" ".join(re.findall(rb"^family-ids (.+)$", raw, re.M)).split())

    def related(self, other):
        return (self.identity == other.identity or self.ed == other.ed
                or self.ip.split(".")[:2] == other.ip.split(".")[:2]
                or (self.ipv6 and other.ipv6 and self.ipv6[0][:4] == other.ipv6[0][:4])
                or (other.identity in self.family and self.identity in other.family)
                or bool(self.families & other.families))

    def link_specifiers(self):
        specs = [(0, ipaddress.IPv4Address(self.ip).packed + struct.pack("!H", self.port))]
        if self.ipv6:
            specs.append((1, self.ipv6[0] + struct.pack("!H", self.ipv6[1])))
        specs += [(2, self.identity), (3, self.ed)]
        return specs

    def specs(self):
        specs = self.link_specifiers()
        return bytes([len(specs)]) + b"".join(bytes([tag, len(value)]) + value for tag, value in specs)


def parameters(value):
    return {k.decode(): int(v) for k, v in (field.split(b"=", 1) for field in value.split())}


class Directory:
    def __init__(self, data, times):
        self.valid, self.fresh, self.until = times
        required = capabilities(line(data, b"required-client-protocols"))
        if any(not needed <= CLIENT_CAPABILITIES.get(name, set()) for name, needed in required.items()):
            raise ValueError("The signed directory requires a Tor client capability Veilroute does not implement")
        self.params = parameters(line(data, b"params"))
        if any(self.params.get(name, 0) > 1 for name in ("sendme_accept_min_version", "sendme_emit_min_version")):
            raise ValueError("The signed directory requires a newer Tor flow-control acknowledgement")
        self.weights = parameters(line(data, b"bandwidth-weights"))
        self.srv = {}
        for when in (b"previous", b"current"):
            fields = re.findall(rb"^shared-rand-" + when + rb"-value \d+ (\S+)", data, re.M)
            if fields:
                self.srv[when] = b64(fields[0], 32)
        self.relays = {}
        self.vanguards = []
        ntor_support = {}
        body = data.partition(b"\ndirectory-footer\n")[0]
        for row in body.split(b"\nr ")[1:]:
            header = row.partition(b"\n")[0].split()
            identity = b64(header[1], 20)
            ip = str(ipaddress.IPv4Address(header[4].decode()))
            port = int(header[5])
            flags = frozenset(line(row, b"s").split())
            ipv6 = re.search(rb"^a \[([^]]+)\]:(\d+)$", row, re.M)
            v6 = (ipaddress.IPv6Address(ipv6[1].decode()).packed, int(ipv6[2])) if ipv6 else None
            bw = parameters(line(row, b"w"))["Bandwidth"]
            advertised = line(row, b"pr")
            if advertised not in ntor_support:
                ntor_support[advertised] = 4 in capabilities(advertised).get(b"Relay", set())
            self.relays[identity] = Relay(identity, ip, port, b64(line(row, b"m"), 32), flags, bw, v6,
                                          ntor_support[advertised])

    def require_valid(self, now):
        if not self.valid <= now < self.until:
            raise ValueError("Tor directory is outside its validity period")

    def choose(self, role, excluded=(), *, separate_families=False):
        candidates, weights = [], []
        identities = {r.identity for r in excluded}
        keys = {r.ed for r in excluded}
        for relay in self.relays.values():
            flags = relay.flags
            if not relay.eligible(role):
                continue
            if relay.identity in identities or relay.ed in keys:
                continue
            if separate_families and any(relay.related(other) for other in excluded):
                continue
            guard, exit_ = b"Guard" in flags, b"Exit" in flags
            category = ("d" if exit_ else "g") if guard else ("e" if exit_ else "m")
            position = "g" if role == "guard" else "m"
            weight = relay.bandwidth * self.weights["W" + position + category]
            if weight > 0:
                candidates.append(relay)
                weights.append(weight)
        if not candidates:
            raise ValueError("No eligible independent relay for circuit")
        return RNG.choices(candidates, weights=weights, k=1)[0]

    def time_period(self):
        length = max(30, min(14400, self.params.get("hsdir-interval", 1440)))
        voting = self.fresh - self.valid
        period = (self.valid - 12*voting) // (60*length)
        return period, length

    def hsdirs(self, blinded):
        period, length = self.time_period()
        voting = self.fresh - self.valid
        srv = self.srv.get(b"previous" if self.valid % (24*voting) < 12*voting else b"current")
        if srv is None:
            srv = sha3(b"shared-random-disaster" + struct.pack("!QQ", length, period))
        ring = sorted((sha3(b"node-idx" + r.ed + srv + struct.pack("!QQ", period, length)), r.identity)
                      for r in self.relays.values() if b"HSDir" in r.flags and r.ed)
        if not ring:
            raise ValueError("No authenticated hidden-service directories")
        chosen = []
        spread = max(1, min(128, self.params.get("hsdir_spread_fetch", 3)))
        for replica in range(1, 1 + max(1, min(16, self.params.get("hsdir_n_replicas", 2)))):
            key = sha3(b"store-at-idx" + blinded + struct.pack("!QQQ", replica, length, period))
            offset = bisect.bisect_right(ring, (key, b"\xff"*20))
            count = 0
            for step in range(len(ring)):
                identity = ring[(offset+step) % len(ring)][1]
                if identity not in chosen:
                    chosen.append(identity)
                    count += 1
                    if count == spread:
                        break
        RNG.shuffle(chosen)
        return [self.relays[identity] for identity in chosen]


def state_database(directory, *, tor_only=False):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    meta = directory.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise ValueError("Use a private, user-owned onion state directory with mode 0700")
    filename = "tor-only.sqlite3" if tor_only else "vpn.sqlite3"
    db = sqlite3.connect(directory / filename, timeout=15)
    db.execute("CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, value BLOB NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS micro (digest BLOB PRIMARY KEY, body BLOB NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS vanguards (identity BLOB PRIMARY KEY, expires INTEGER NOT NULL)")
    return db


def micro_batch(peer, digests):
    path = "/tor/micro/d/" + "-".join(map(encode64, digests))
    data = fetch(peer, path, 8 << 20)
    matches = {}
    for body in re.split(rb"(?=^onion-key\n)", data, flags=re.M):
        if body.startswith(b"onion-key\n"):
            digest = hashlib.sha256(body).digest()
            if digest in digests:
                matches[digest] = body
    return matches


class DirectoryUnavailable(ConnectionError):
    """A complete authenticated directory could not be obtained."""


@dataclass(frozen=True)
class Consensus:
    document: bytes
    certs: bytes
    valid: int
    fresh: int
    until: int

    @classmethod
    def authenticate(cls, document, certs):
        return cls(document, certs, *verify_consensus(document, certs, int(time.time())))


def saved_documents(db):
    return dict(db.execute("SELECT name,value FROM metadata WHERE name IN ('consensus','certs')"))


@contextmanager
def directory_write(db):
    if db.in_transaction:
        yield
    else:
        with db:
            db.execute("BEGIN IMMEDIATE")
            yield


def refresh_consensus(cached, peers, notify):
    if cached is not None and time.time() < cached.fresh:
        return cached, peers
    notify("Authenticating the public Tor directory")
    for peer in peers:
        try:
            raw = fetch(peer, "/tor/status-vote/current/consensus-microdesc", 12 << 20)
            certs = fetch(peer, "/tor/keys/all", 1 << 20)
            candidate = Consensus.authenticate(raw, certs)
        except (OSError, ValueError, http.client.HTTPException, zlib.error):
            continue
        if cached is None or candidate.valid > cached.valid:
            # Fetch missing descriptors from the peer serving this consensus first.
            return candidate, [peer] + [other for other in peers if other != peer]
    if cached is not None:
        return cached, peers
    raise DirectoryUnavailable("Could not obtain a current consensus signed by a majority of Tor authorities")


def hydrate_directory(db, consensus, peers, notify):
    info = Directory(consensus.document, (consensus.valid, consensus.fresh, consensus.until))
    wanted = {r.digest for r in info.relays.values()}
    bodies = {d: b for d, b in db.execute("SELECT digest,body FROM micro")
              if d in wanted and hashlib.sha256(b).digest() == d}
    valid_cached = set(bodies)
    missing = sorted(wanted - valid_cached)
    if missing and peers:
        notify(f"Fetching {len(missing)} authenticated public relay descriptions")
    # Cache by the signed digest. Batches contain public directory data independent of the service.
    for peer in peers:
        if not missing:
            break
        chunks = [missing[i:i+90] for i in range(0, len(missing), 90)]
        try:
            # Probe the cache before scheduling a whole directory's worth of requests.
            bodies.update(micro_batch(peer, chunks[0]))
            pool = ThreadPoolExecutor(max_workers=3)
            try:
                for found in pool.map(lambda chunk: micro_batch(peer, chunk), chunks[1:]):
                    bodies.update(found)
            finally:
                pool.shutdown(wait=True, cancel_futures=True)
        except (OSError, ValueError, http.client.HTTPException, zlib.error):
            pass
        missing = sorted(wanted - bodies.keys())
    if missing:
        raise DirectoryUnavailable("Incomplete authenticated Tor directory. Retry after directory caches synchronize")
    for relay in info.relays.values():
        relay.hydrate(bodies[relay.digest])
    return info, bodies, valid_cached


def prepare_directory(db, saved, notify):
    try:
        cached = Consensus.authenticate(saved["consensus"], saved["certs"])
    except (KeyError, ValueError):
        cached = None
    peers = list(AUTHORITIES.values())
    RNG.shuffle(peers)
    chosen, peers = refresh_consensus(cached, peers, notify)
    try:
        info, bodies, valid_cached = hydrate_directory(db, chosen, peers, notify)
    except DirectoryUnavailable:
        if cached is None or chosen is cached:
            raise
        # A new consensus may be published before all its descriptors.
        # Only a complete, independently verified local set can fill the gap.
        chosen = cached
        info, bodies, valid_cached = hydrate_directory(db, chosen, (), notify)
    return chosen, info, bodies, valid_cached


def load_network(db, notify):
    while True:
        saved = saved_documents(db)
        try:
            chosen, info, bodies, valid_cached = prepare_directory(db, saved, notify)
        except DirectoryUnavailable:
            if saved_documents(db) != saved:
                continue
            raise

        with directory_write(db):
            if saved_documents(db) != saved:
                # Another process published a directory during I/O. Read its
                # signed snapshot before choosing or changing any guards.
                continue
            now = time.time()
            info.require_valid(now)
            present = {row[0] for row in db.execute("SELECT digest FROM micro")}
            db.executemany("DELETE FROM micro WHERE digest=?", ((d,) for d in present - bodies.keys()))
            refresh = bodies.keys() - (valid_cached & present)
            db.executemany("INSERT OR REPLACE INTO micro VALUES (?,?)", ((d, bodies[d]) for d in refresh))
            if saved.get("consensus") != chosen.document or saved.get("certs") != chosen.certs:
                db.executemany("INSERT OR REPLACE INTO metadata VALUES (?,?)",
                               [("consensus", chosen.document), ("certs", chosen.certs)])
            guards = select_guards(db, info)
        if now >= chosen.fresh:
            notify("Using the verified Tor directory within its signed validity period")
        return info, guards


def select_guards(db, info):
    # Share entry and time-limited layer-two guards across clients using this database.
    with directory_write(db):
        row = db.execute("SELECT value FROM metadata WHERE name='guards'").fetchone()
        stored = row[0].split(b" ") if row else []
        selected = []
        for entry in stored:
            relay = info.relays.get(bytes.fromhex(entry.decode()))
            if relay and relay.eligible("guard"):
                selected.append(relay)
        while len(selected) < 3:
            selected.append(info.choose("guard", selected, separate_families=True))
        packed = b" ".join(r.identity.hex().encode() for r in selected)
        db.execute("INSERT OR REPLACE INTO metadata VALUES ('guards',?)", (packed,))

        now = int(time.time())
        count = min(19, max(1, info.params.get("guard-hs-l2-number", 4)))
        layer = []
        entries = {r.identity for r in selected}
        for identity, expires in db.execute("SELECT identity,expires FROM vanguards ORDER BY rowid"):
            relay = info.relays.get(identity)
            if identity not in entries and relay and relay.eligible("middle") and expires > now:
                layer.append((relay, expires))
        layer = layer[:count]
        while len(layer) < count:
            relay = info.choose("middle", [*selected, *(node for node, _ in layer)])
            lifetime = max(RNG.randint(86400, 22*86400), RNG.randint(86400, 22*86400))
            layer.append((relay, now + lifetime))
        db.execute("DELETE FROM vanguards")
        db.executemany("INSERT INTO vanguards VALUES (?,?)", ((r.identity, expiry) for r, expiry in layer))
        info.vanguards = [relay for relay, _ in layer]
        return selected
