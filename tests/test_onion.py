"""Offline regression tests for the public v3 onion client."""

import base64
import hashlib
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import closing, contextmanager, nullcontext
from datetime import datetime, timezone
from functools import partial
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from onion import circuit, directory, service
from onion.client import protected_namespace
from onion.crypto import CTR, Cursor, IDENTITY, P, X25519, certificate, encap, sha3
from onion.http import ServiceTLS, request


PROJECT = Path(__file__).resolve().parents[1]
TOR_PROJECT = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"


def onion_name(identity, version=b"\x03"):
    check = sha3(b".onion checksum" + identity + version)[:2]
    return base64.b32encode(identity + check + version).decode().lower() + ".onion"


def relay(number):
    seed = bytes([number])
    return directory.Relay(
        seed * 20, f"192.{number}.2.1", 9001, sha3(seed), frozenset(b"Running Valid Stable Fast Guard HSDir".split()),
        100, None, True, ed=sha3(b"ed" + seed), ntor=sha3(b"ntor" + seed),
    )


def sample_directory():
    info = directory.Directory.__new__(directory.Directory)
    info.relays = {r.identity: r for r in map(relay, range(1, 17))}
    info.weights = {"Wgg": 10000, "Wmg": 10000}
    info.params = {}
    info.valid, info.fresh, info.until = 1700006400, 1700010000, 1700017200
    info.srv = {b"previous": b"A" * 32, b"current": b"B" * 32}
    info.vanguards = []
    return info


def openssl(*args, cwd):
    return subprocess.run(["openssl", *args], cwd=cwd, capture_output=True, check=True).stdout


def pem(label, value):
    return b"-----BEGIN " + label + b"-----\n" + base64.b64encode(value) + b"\n-----END " + label + b"-----\n"


class AddressAndStreamTests(unittest.TestCase):
    def test_address_validates_identity_checksum_version_port_and_authority(self):
        target = service.Target.parse("https://API." + TOR_PROJECT.upper() + ".:8443/p?q=1#local")
        self.assertEqual((target.hostname, target.authority, target.port, target.resource, target.tls),
                         ("api." + TOR_PROJECT, "api." + TOR_PROJECT + ":8443", 8443, "/p?q=1", True))
        self.assertEqual(onion_name(target.identity), TOR_PROJECT)
        for url in ["http://example.org/", "http://user@" + TOR_PROJECT, "http://" + TOR_PROJECT + ":0",
                    "http://" + TOR_PROJECT + ":65536", "http://a.."+TOR_PROJECT, "http://" + TOR_PROJECT + "/x\ny",
                    "http://a" + TOR_PROJECT[1:], "http://" + onion_name(target.identity, b"\x02"),
                    "http://" + onion_name(IDENTITY), "http://" + onion_name(bytes(32)),
                    "http://" + onion_name(P.to_bytes(32, "little"))]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                service.Target.parse(url)

    def test_cli_rejects_clearnet_before_creating_state(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state"
            result = subprocess.run(
                [sys.executable, "-BEs", str(PROJECT / "src/veilroute.py"), "onion-get", "--tor-only",
                 "--state-dir", state], input=b"https://example.invalid/\n", capture_output=True, timeout=5,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertFalse(state.exists())
            self.assertNotIn(b"example.invalid", result.stderr)

    def test_namespace_requires_only_loopback_and_a_tun(self):
        contents = {"tun_flags": "0x1001\n", "carrier": "1\n"}
        with patch("onion.client.sys.platform", "linux"), \
             patch("onion.client.socket.if_nameindex", return_value=[(1, "lo"), (2, "vr0")]), \
             patch("onion.client.Path.is_file", return_value=True), \
             patch("onion.client.Path.read_text", autospec=True,
                   side_effect=lambda p: contents[p.name]):
            protected_namespace("vr0")
            with patch.dict(contents, tun_flags="0x1002"), self.assertRaises(ValueError):
                protected_namespace("vr0")
            with patch.dict(contents, carrier="0\n"), self.assertRaisesRegex(ConnectionError, "tunnel is down"):
                protected_namespace("vr0")
            with patch("onion.client.socket.if_nameindex", return_value=[(1, "lo"), (2, "vr0"), (3, "eth0")]), \
                 self.assertRaises(ValueError):
                protected_namespace("vr0")

    def test_response_limits_truncation_and_redirects(self):
        responses = [
            (b"200 OK\r\nContent-Length: 3\r\n\r\nabc", 3, b"abc"),
            (b"200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", 3, b"abc"),
            (b"200 OK\r\nContent-Length: 4\r\n\r\nabc", 4, ConnectionError),
            (b"200 OK\r\nContent-Length: 4\r\n\r\nabcd", 3, ValueError),
            (b"200 OK\r\n\r\nabcd", 3, ValueError),
            (b"200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nxy", 5, ConnectionError),
            (b"302 Moved\r\nLocation: https://example.com\r\n\r\n", 10, ConnectionError),
        ]
        for raw, limit, expected in responses:
            stream = Mock()
            stream.receive.side_effect = iter([b"HTTP/1.1 " + raw, b"", b""])
            with self.subTest(raw=raw):
                if isinstance(expected, bytes):
                    self.assertEqual(request(stream, b"GET / HTTP/1.0\r\n\r\n", limit), expected)
                else:
                    with self.assertRaises(expected):
                        request(stream, b"GET / HTTP/1.0\r\n\r\n", limit)
                stream.sendall.assert_called_once()

    def test_flow_control_acknowledges_the_digest_of_the_hundredth_cell(self):
        hop = SimpleNamespace(backward_hash=hashlib.sha3_256(b"100th cell"))
        wire = Mock(window=1000, hops=[hop])
        wire.next.return_value = (4, 1, b"")
        stream = circuit.Stream(wire, 80)
        wire.poll.return_value = (2, 1, b"data")
        for _ in range(100):
            self.assertEqual(stream.receive(), b"data")
        self.assertEqual([call.args for call in wire.send.call_args_list[1:]],
                         [(5, 1, b""), (5, 0, b"\x01\x00\x14" + hop.backward_hash.digest()[:20]), (5, 1, b"")])

    def test_partial_guard_cell_invalidates_channel(self):
        link = circuit.Link.__new__(circuit.Link)
        link.broken, link.deadline, link.sock = False, time.monotonic() + 60, Mock()
        link.sock.recv.side_effect = [b"x", TimeoutError()]
        with self.assertRaises(TimeoutError):
            link.read(5)
        with self.assertRaises(ConnectionError):
            link.remaining()

    def test_application_error_does_not_repeat_an_authenticated_get(self):
        info = sample_directory()
        guard, intro_relay = list(info.relays.values())[:2]
        intro = service.Introduction(intro_relay, b"", b"A"*32, X25519().public)
        wire, intro_path, rend_path = Mock(), Mock(), Mock()
        wire.guard = guard
        rend_path.hops = []
        intro_path.expect.return_value = b"\0\0\0"
        with patch.object(service, "fetch_descriptor", return_value=([intro, intro], b"S"*32)), \
             patch.object(service, "path", side_effect=[nullcontext(rend_path), nullcontext(intro_path)]), \
             patch.object(service, "Rendezvous") as handshake, patch.object(service, "Stream") as stream:
            handshake.return_value.finish.return_value = bytes(128)
            with self.assertRaisesRegex(ConnectionError, "HTTP error"):
                with service.open_service(wire, info, service.Target.parse("http://" + TOR_PROJECT), Mock()):
                    raise ConnectionError("HTTP error")
            stream.assert_called_once()
            stream.return_value.close.assert_called_once()


class ProtocolTests(unittest.TestCase):
    def test_published_hs_ntor_vector_and_legacy_padding(self):
        # Tor v3 onion-service specification, appendix G.1.
        hexbytes = bytes.fromhex
        intro = service.Introduction(None, b"",
            hexbytes("34E171E4358E501BFF21ED907E96AC6BFEF697C779D040BBAF49ACC30FC5D21F"),
            hexbytes("8E5127A40E83AABF6493E41F142B6EE3604B85A3961CD7E38D247239AFF71979"))
        subcredential = hexbytes("0085D26A9DEBA252263BF0231AEAC59B17CA11BAD8A218238AD6487CBAD68B57")
        ephemeral = X25519(hexbytes("60B4D6BF5234DCF87A4E9D7487BDF3F4A69B6729835E825CA29089CFDDA1E341"))
        hs = service.Rendezvous(intro, subcredential, key=ephemeral)
        self.assertEqual(hs.enc_key, hexbytes("9B8917BA3D05F3130DACCE5300C3DC27F6D012912F1C733036F822D0ED238706"))
        self.assertEqual(hs.mac_key, hexbytes("FC4058DA59D4DF61E7B40985D122F502FD59336BC21C30CAF5E7F0D4A2C38FD5"))
        reply = hexbytes("8FBE0DB4D4A9C7FF46701E3E0EE7FD05CD28BE4F302460ADDEEC9E93354EE700"
                         "4A92E8437B8424D5E5EC279245D5C72B25A0327ACF6DAF902079FCB643D8B208")
        seed = hexbytes("4D0C72FE8AFF35559D95ECC18EB5A36883402B28CDFD48C8A530A5A3D7D578DB")
        expected = hashlib.shake_256(seed + service.HS + b":hs_key_expand").digest(128)
        self.assertEqual(hs.finish(reply), expected)
        self.assertEqual(hs.finish(reply + bytes(range(84))), expected)
        for invalid in [reply[:-1], reply[:-1] + bytes([reply[-1] ^ 1]), bytes(32) + reply[32:]]:
            with self.assertRaises(ValueError):
                hs.finish(invalid)

    def test_persistent_guards_vanguards_and_path_lengths(self):
        info = sample_directory()
        with tempfile.TemporaryDirectory() as folder, closing(directory.state_database(Path(folder))) as db:
            entries = directory.select_guards(db, info)
            original = list(info.vanguards)
            self.assertEqual(len(original), 4)
            self.assertEqual(len({r.identity for r in entries + original}), 7)
            with closing(directory.state_database(Path(folder))) as fresh:
                self.assertEqual(directory.select_guards(fresh, info), entries)
                self.assertEqual(info.vanguards, original)
            with closing(directory.state_database(Path(folder), tor_only=True)) as direct:
                self.assertIsNone(direct.execute("SELECT value FROM metadata WHERE name='guards'").fetchone())
                self.assertEqual(direct.execute("SELECT count(*) FROM vanguards").fetchone()[0], 0)
            dest = next(r for r in info.relays.values() if r not in entries + original)
            for is_rend, length in [(False, 4), (True, 3)]:
                with patch.object(circuit, "Circuit") as constructor:
                    with circuit.path(SimpleNamespace(guard=entries[0]), info, dest, rendezvous=is_rend):
                        pass
                    built = [c.args[0] for c in constructor.return_value.extend.call_args_list]
                    self.assertEqual((len(built), built[0], built[-1]), (length, entries[0], dest))
                    self.assertIn(built[1], original)
                    self.assertEqual(len({r.identity for r in built}), length)
                    constructor.return_value.close.assert_called_once()
            with db:
                db.execute("UPDATE vanguards SET expires=0 WHERE identity=?", (original[0].identity,))
            del info.relays[original[0].identity]
            directory.select_guards(db, info)
            self.assertEqual(len(info.vanguards), 4)
            self.assertNotIn(original[0], info.vanguards)
            self.assertTrue(all(r in info.vanguards for r in original[1:]))

    def test_hsdir_replicas_and_rollover(self):
        info = sample_directory()
        start = 1700006400  # midnight UTC
        def set_time(stamp):
            info.valid, info.fresh = stamp, stamp + 3600
        set_time(start + 11*3600)
        before, length = info.time_period()
        first = {r.identity for r in info.hsdirs(sha3(b"test service"))}
        self.assertEqual(len(first), 6)
        set_time(start + 12*3600)
        self.assertEqual(info.time_period(), (before + 1, length))
        second = {r.identity for r in info.hsdirs(sha3(b"test service"))}
        self.assertEqual(len(second), 6)
        self.assertNotEqual(first, second)

    def test_directory_uses_only_authentic_microdescriptor_bytes(self):
        body = b"onion-key\noriginal\n"
        digest = hashlib.sha256(body).digest()
        with patch.object(directory, "fetch", return_value=body + b"onion-key\nan unrelated relay\n"):
            self.assertEqual(directory.micro_batch(("127.0.0.1", 80), [digest]), {digest: body})
        with patch.object(directory, "fetch", return_value=body.replace(b"original", b"modified")):
            self.assertEqual(directory.micro_batch(("127.0.0.1", 80), [digest]), {})

    def test_capabilities_are_independent_flags(self):
        self.assertEqual(directory.capabilities(b"Relay=2,4-5 Link=4-5"),
                         {b"Relay": {2, 4, 5}, b"Link": {4, 5}})
        for spec in [b"Relay=5-3", b"Relay=64", b"Relay=2 Relay=6"]:
            with self.assertRaises(ValueError):
                directory.capabilities(spec)
        with self.assertRaisesRegex(ValueError, "does not implement"):
            directory.Directory(b"required-client-protocols Link=6\n", (0, 1, 2))


class AuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        files = tempfile.TemporaryDirectory()
        cls.addClassCleanup(files.cleanup)
        root = Path(files.name)
        cls.now = directory.timestamp(b"2026-11-28 22:00:00")
        cls.header = (b"network-status-version 3 microdesc\nvote-status consensus\n"
                      b"valid-after 2026-11-28 21:00:00\nfresh-until 2026-11-28 23:00:00\n"
                      b"valid-until 2026-11-29 02:00:00\ndirectory-footer\n")
        cls.certs, cls.signers, cls.trusted = [], [], {}

        def keypair(stem):
            private = stem + ".pem"
            openssl("genrsa", "-out", private, "1024", cwd=root)
            der = openssl("rsa", "-in", private, "-traditional", "-outform", "DER", cwd=root)
            fields = Cursor(directory.der_field(Cursor(der), 48))
            _, n, _, d = [int.from_bytes(directory.der_field(fields, 2), "big") for _ in range(4)]
            public = openssl("rsa", "-in", private, "-RSAPublicKey_out", "-outform", "DER", cwd=root)
            def sign(digest):
                size = (n.bit_length() + 7) // 8
                em = b"\0\x01" + (size - len(digest) - 3) * b"\xff" + b"\0" + digest
                return pow(int.from_bytes(em, "big"), d, n).to_bytes(size, "big")
            return public, sign

        for i in range(3):
            master, master_sign = keypair(f"identity-{i}")
            signer, relay_sign = keypair(f"signer-{i}")
            identity = hashlib.sha1(master).hexdigest().upper()
            cls.trusted[identity] = ("127.0.0.1", 8000+i)
            cert = (b"dir-key-certificate-version 3\nfingerprint " + identity.encode() +
                    b"\ndir-key-published 2026-11-01 00:00:00\ndir-key-expires 2026-12-01 00:00:00\n"
                    b"dir-identity-key\n" + pem(b"RSA PUBLIC KEY", master) + b"dir-signing-key\n" +
                    pem(b"RSA PUBLIC KEY", signer) + b"dir-key-crosscert\n" +
                    pem(b"ID SIGNATURE", relay_sign(bytes.fromhex(identity))) + b"dir-key-certification\n")
            cls.certs.append(cert + pem(b"SIGNATURE", master_sign(hashlib.sha1(cert).digest())))
            cls.signers.append((identity.encode(), hashlib.sha1(signer).hexdigest().upper().encode(), relay_sign))
        cls.votes = cls.signatures(cls.header)

    @classmethod
    def signatures(cls, header):
        prefix = b"directory-signature "
        digest = hashlib.sha256(header + prefix).digest()
        return [prefix + b"sha256 " + identity + b" " + fingerprint + b"\n" + pem(b"SIGNATURE", sign(digest))
                for identity, fingerprint, sign in cls.signers]

    def test_majority_requires_distinct_pinned_signers_and_fresh_signed_content(self):
        def verify(header, votes, certs=None, now=None):
            return directory.verify_consensus(header + b"".join(votes), b"".join(self.certs if certs is None else certs),
                                              self.now if now is None else now, self.trusted)
        self.assertEqual(verify(self.header, self.votes[:2])[0], directory.timestamp(b"2026-11-28 21:00:00"))
        for header, votes, certs, now in [
            (self.header, self.votes[:1] * 3, self.certs, self.now),
            (self.header, self.votes, self.certs[:1], self.now),
            (self.header.replace(b"directory-footer", b"modified"), self.votes, self.certs, self.now),
            (self.header, self.votes, self.certs, self.now + 86400),
            (self.header, self.votes, [c.replace(b"2026-12-01", b"2026-11-27") for c in self.certs], self.now),
            (self.header, self.votes, [c.replace(b"2026-12-01", b"2026-12-02") for c in self.certs], self.now),
        ]:
            with self.assertRaises(ValueError):
                verify(header, votes, certs, now)

    def public_documents(self, start, *, first_relay=1, count=10, protocols=b"Link=4"):
        def timestamp(stamp):
            return datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%d %H:%M:%S").encode()

        header = (b"network-status-version 3 microdesc\nvote-status consensus\nvalid-after " + timestamp(start)
                  + b"\nfresh-until " + timestamp(start+3600) + b"\nvalid-until " + timestamp(start+10800)
                  + b"\nrequired-client-protocols " + protocols + b"\nparams circwindow=1000\n")
        rows, descriptions = [], []
        for node in map(relay, range(first_relay, first_relay + count)):
            body = (b"onion-key\nfixture\nid ed25519 " + base64.b64encode(node.ed)
                    + b"\nntor-onion-key " + base64.b64encode(node.ntor) + b"\n")
            descriptions.append(body)
            rows.append(b"r fixture " + base64.b64encode(node.identity) + b" " + timestamp(start) + b" "
                        + node.ip.encode() + b" 9001 0\nm " + base64.b64encode(hashlib.sha256(body).digest())
                        + b"\ns Fast Guard HSDir Running Stable Valid\npr Relay=4\nw Bandwidth=100\n")
        header += b"".join(rows) + b"directory-footer\nbandwidth-weights Wgg=10000 Wmg=10000\n"
        return header + b"".join(self.signatures(header)), b"".join(descriptions)

    def initialize_cache(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = self.enterContext(closing(directory.state_database(self.folder)))
        real_verifier = partial(directory.verify_consensus, trusted=self.trusted)
        self.enterContext(patch.object(directory, "verify_consensus", real_verifier))
        self.enterContext(patch.object(directory, "AUTHORITIES", self.trusted))
        self.clock = self.enterContext(patch.object(directory.time, "time", return_value=self.now + 1))
        self.published = self.public_documents(self.now)
        self.fetch = self.enterContext(patch.object(directory, "fetch", side_effect=self.serve_public))
        self.report = Mock()
        info, entries = directory.load_network(self.db, self.report)
        self.assertEqual((info.valid, len(entries), len(info.vanguards)), (self.now, 3, 4))
        self.fetch.reset_mock()
        return info, entries

    def serve_public(self, peer, path, limit):
        if path == "/tor/status-vote/current/consensus-microdesc":
            return self.published[0]
        if path == "/tor/keys/all":
            return b"".join(self.certs)
        self.assertTrue(path.startswith("/tor/micro/d/"))
        return self.published[1]

    def test_refresh_outage_preserves_verified_cache_until_exact_expiry(self):
        original, entries = self.initialize_cache()
        self.fetch.side_effect = OSError("directory offline")
        self.assertEqual(directory.load_network(self.db, self.report)[1], entries)
        self.fetch.assert_not_called()
        self.clock.return_value = original.fresh
        saved, saved_entries = directory.load_network(self.db, self.report)
        self.assertEqual((saved.valid, saved_entries, saved.vanguards), (original.valid, entries, original.vanguards))
        self.assertEqual(self.fetch.call_count, len(self.trusted))
        self.clock.return_value = original.until
        with self.assertRaises(directory.DirectoryUnavailable):
            directory.load_network(self.db, self.report)
        self.published = self.public_documents(original.until)
        self.fetch.side_effect = self.serve_public
        self.assertEqual(directory.load_network(self.db, self.report)[0].valid, original.until)

    def test_cached_consensus_cannot_roll_back_or_publish_partial_replacement(self):
        original, entries = self.initialize_cache()
        original_document = self.published[0]
        self.clock.return_value = original.fresh + 1
        self.published = self.public_documents(original.valid - 3600, first_relay=21)
        self.assertEqual(directory.load_network(self.db, self.report)[1], entries)
        self.assertEqual(directory.saved_documents(self.db)["consensus"], original_document)
        next_document, bodies = self.public_documents(original.fresh, first_relay=31)
        self.published = next_document, b""
        self.assertEqual(directory.load_network(self.db, self.report)[0].valid, original.valid)
        self.assertEqual(directory.saved_documents(self.db)["consensus"], original_document)
        self.published = next_document, bodies
        updated, new_entries = directory.load_network(self.db, self.report)
        self.assertEqual(updated.valid, original.fresh)
        self.assertTrue(all(node.identity in updated.relays for node in new_entries))
        self.assertEqual(directory.saved_documents(self.db)["consensus"], next_document)

    def test_refresh_retains_capability_checks_and_rejects_damaged_cache(self):
        original, _ = self.initialize_cache()
        self.clock.return_value = original.fresh + 1
        self.published = self.public_documents(original.fresh, protocols=b"Link=6")
        with self.assertRaisesRegex(ValueError, "does not implement"):
            directory.load_network(self.db, self.report)
        self.fetch.side_effect = OSError("directory offline")
        with self.db:
            self.db.execute("UPDATE micro SET body=? WHERE rowid=(SELECT min(rowid) FROM micro)", (b"incomplete",))
        with self.assertRaisesRegex(directory.DirectoryUnavailable, "Incomplete"):
            directory.load_network(self.db, self.report)
        with self.db:
            self.db.execute("UPDATE metadata SET value=? WHERE name='certs'", (b"",))
        with self.assertRaisesRegex(directory.DirectoryUnavailable, "majority"):
            directory.load_network(self.db, self.report)

    def test_unusable_guard_set_rolls_back_the_whole_directory_update(self):
        original, entries = self.initialize_cache()
        saved = self.published[0]
        self.clock.return_value = original.fresh + 1
        self.published = self.public_documents(original.fresh, first_relay=41, count=1)
        with self.assertRaisesRegex(ValueError, "No eligible independent relay"):
            directory.load_network(self.db, self.report)
        self.fetch.side_effect = OSError("directory offline")
        with closing(directory.state_database(self.folder)) as restarted:
            self.assertEqual(directory.saved_documents(restarted)["consensus"], saved)
            info, guards = directory.load_network(restarted, self.report)
        self.assertEqual((info.valid, guards, info.vanguards), (original.valid, entries, original.vanguards))

    def test_expiration_during_refresh_stops_before_using_existing_guards(self):
        original, _ = self.initialize_cache()
        self.clock.return_value = original.until - 1

        def offline(*args):
            self.clock.return_value = original.until
            raise OSError("directory offline")

        self.fetch.side_effect = offline
        with self.assertRaisesRegex(ValueError, "validity period"):
            directory.load_network(self.db, self.report)

    def test_concurrent_refresh_returns_newer_committed_directory_and_matching_guards(self):
        original, _ = self.initialize_cache()
        self.clock.return_value = original.fresh + 1
        intermediate = self.public_documents(original.valid + 1800, first_relay=21)
        newest = self.public_documents(original.fresh, first_relay=41)
        observed = []

        def slow_mirror(peer, path, limit):
            if not observed:
                self.published = newest
                with closing(directory.state_database(self.folder)) as second, patch.object(
                    directory, "fetch", side_effect=self.serve_public
                ):
                    observed.append(directory.load_network(second, self.report))
                self.published = intermediate
            return self.serve_public(peer, path, limit)

        self.fetch.side_effect = slow_mirror
        info, entries = directory.load_network(self.db, self.report)
        newest_info, newest_entries = observed[0]
        self.assertEqual((info.valid, entries, info.vanguards), (original.fresh, newest_entries, newest_info.vanguards))
        self.assertEqual(directory.saved_documents(self.db)["consensus"], newest[0])


class DescriptorAndTLSTests(unittest.TestCase):
    def setUp(self):
        files = tempfile.TemporaryDirectory()
        self.addCleanup(files.cleanup)
        self.root = Path(files.name)

    def ed_key(self, name):
        openssl("genpkey", "-algorithm", "ED25519", "-out", name + ".pem", cwd=self.root)
        pub = openssl("pkey", "-in", name + ".pem", "-pubout", "-outform", "DER", cwd=self.root)[-32:]
        def sign(data):
            path = self.root / "message"
            path.write_bytes(data)
            return openssl("pkeyutl", "-sign", "-rawin", "-inkey", name + ".pem", "-in", path.name, cwd=self.root)
        return pub, sign

    def test_guard_requires_both_the_consensus_identity_and_the_current_tls_leaf(self):
        master, sign_identity = self.ed_key("guard")
        signing, sign_transport = self.ed_key("channel")
        leaf = b"test TLS leaf DER"
        expiry = int(time.time() / 3600) + 24

        def make_cert(kind, key_type, subject, signer, sign):
            data = struct.pack("!BBIB", 1, kind, expiry, key_type) + subject + b"\x01\x00\x20\x04\0" + signer
            return data + sign(data)

        identity = make_cert(4, 1, signing, master, sign_identity)
        transport = make_cert(5, 3, hashlib.sha256(leaf).digest(), signing, sign_transport)
        certs = b"\x02" + struct.pack("!BH", 4, len(identity)) + identity + struct.pack("!BH", 5, len(transport)) + transport
        for peer_key, presented_leaf, valid in [(master, leaf, True), (master, b"different leaf", False),
                                                 (sha3(b"other guard"), leaf, False)]:
            wire = circuit.Link.__new__(circuit.Link)
            wire.guard = SimpleNamespace(ed=peer_key, ip="192.0.2.1")
            wire.sock = Mock()
            wire.sock.getpeercert.return_value = presented_leaf
            wire.read = Mock(side_effect=[struct.pack("!HBH", 0, 7, 2), b"\0\x05"])
            wire.cell = Mock(side_effect=[(0, 129, certs), (0, 8, b"")])
            wire.send_cell = Mock()
            if valid:
                wire.handshake()
                wire.send_cell.assert_called_once()
            else:
                with self.assertRaises(ValueError):
                    wire.handshake()
                wire.send_cell.assert_not_called()

    def test_descriptor_requires_signed_certificate_authenticated_layers_and_matching_relay(self):
        blinded, blind_sign = self.ed_key("blinded")
        signer, document_sign = self.ed_key("descriptor")
        subcredential = sha3(b"test subcredential")
        rev = 42
        info = sample_directory()
        intro = next(iter(info.relays.values()))
        auth = sha3(b"intro auth")
        public = X25519().public
        u = int.from_bytes(public, "little")
        subject = ((u-1)*pow(u+1, -1, P) % P).to_bytes(32, "little")

        def cert(kind, key, pub, sign, expiry=None):
            expiry = expiry if expiry is not None else int(time.time()/3600) + 24
            data = struct.pack("!BBIB", 1, kind, expiry, 1) + key + b"\x01\x00\x20\x04\0" + pub
            return data + sign(data)
        def encrypt(plain, label):
            salt = b"S" * 16
            keys = hashlib.shake_256(blinded + subcredential + struct.pack("!Q", rev) + salt + label).digest(80)
            ciphertext = CTR(keys[:32], keys[32:48]).apply(plain + bytes(8))
            return salt + ciphertext + sha3(encap(keys[48:]) + encap(salt) + ciphertext)

        section = (base64.b64encode(intro.specs()) + b"\nonion-key ntor " + base64.b64encode(intro.ntor) +
                   b"\nauth-key\n" + pem(b"ED25519 CERT", cert(9, auth, signer, document_sign)) +
                   b"enc-key ntor " + base64.b64encode(public) + b"\nenc-key-cert\n" +
                   pem(b"ED25519 CERT", cert(11, subject, signer, document_sign)))
        signing_cert = cert(8, signer, blinded, blind_sign)
        def descriptor(section, *, corrupt=False):
            inner = b"create2-formats 2\nintroduction-point " + section
            encrypted = encrypt(inner, b"hsdir-encrypted-data")
            if corrupt:
                encrypted = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
            outer = encrypt(b"encrypted\n" + pem(b"MESSAGE", encrypted), b"hsdir-superencrypted-data")
            document = (b"hs-descriptor 3\ndescriptor-lifetime 180\ndescriptor-signing-key-cert\n" +
                        pem(b"ED25519 CERT", signing_cert) + b"revision-counter 42\nsuperencrypted\n" + pem(b"MESSAGE", outer))
            return document + b"signature " + base64.b64encode(document_sign(b"Tor onion service descriptor sig v3" + document)) + b"\n"

        valid = descriptor(section)
        parsed, = service.parse_descriptor(valid, blinded, subcredential, info)
        self.assertEqual((parsed.relay, parsed.auth_key, parsed.encryption_key), (intro, auth, public))
        wrong_address = intro.specs().replace(socket.inet_aton(intro.ip), socket.inet_aton("127.0.0.1"))
        wrong_section = section.replace(base64.b64encode(intro.specs()), base64.b64encode(wrong_address))
        for data, root, sub in [
            (valid, sha3(b"other service"), subcredential),
            (valid.replace(b"revision-counter 42", b"revision-counter 43"), blinded, subcredential),
            (valid, blinded, sha3(b"wrong period")),
            (descriptor(section, corrupt=True), blinded, subcredential),
            (descriptor(wrong_section), blinded, subcredential),
        ]:
            with self.assertRaises(ValueError):
                service.parse_descriptor(data, root, sub, info)
        with self.assertRaises(ValueError):
            certificate(cert(8, signer, blinded, blind_sign, 1), 8, blinded)
        with self.assertRaises(ValueError):
            certificate(signing_cert, 9, blinded)

    def test_service_tls_verifies_hostname_ignores_keylog_and_carries_http(self):
        name = "onion-test.invalid"
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
                "-keyout", "leaf.key", "-out", "leaf.crt", "-days", "1", "-subj", "/CN=onion-test",
                "-addext", "subjectAltName=DNS:" + name, cwd=self.root)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.root / "leaf.crt", self.root / "leaf.key")
        for hostname in (name, "other.invalid"):
            with self.subTest(hostname=hostname), self.pair() as pair:
                client, server = pair
                def serve():
                    try:
                        with context.wrap_socket(server, server_side=True) as tls:
                            if tls.recv(256):
                                tls.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    except ssl.SSLError:
                        pass  # The client rejects the wrong hostname during the handshake.
                worker = threading.Thread(target=serve, daemon=True)
                worker.start()
                with patch.dict(os.environ, {"SSL_CERT_FILE": str(self.root / "leaf.crt"),
                                             "SSLKEYLOGFILE": str(self.root / "keys.log")}):
                    stream = SimpleNamespace(receive=lambda: client.recv(4096), sendall=client.sendall)
                    if hostname == name:
                        self.assertEqual(request(ServiceTLS(stream, hostname), b"GET / HTTP/1.0\r\n\r\n", 16), b"ok")
                    else:
                        with self.assertRaisesRegex(ConnectionError, "certificate verification failed"):
                            ServiceTLS(stream, hostname)
                client.close()
                worker.join(3)
                self.assertFalse(worker.is_alive())
        self.assertFalse((self.root / "keys.log").exists())

    @staticmethod
    @contextmanager
    def pair():
        left, right = socket.socketpair()
        with left, right:
            left.settimeout(3)
            right.settimeout(3)
            yield left, right
