"""System libcrypto operations and public-key encodings used by the Tor protocols."""

import base64
import ctypes as c
import ctypes.util
import hashlib
import hmac
import secrets
import struct
import time
from contextlib import contextmanager
from functools import cache


def b64(value, length=None):
    value = base64.b64decode(value + b"=" * (-len(value) % 4), validate=True)
    if length is not None and len(value) != length:
        raise ValueError("Invalid base64 field length")
    return value


def encode64(value):
    return base64.b64encode(value).rstrip(b"=").decode("ascii")


def encap(data):
    return struct.pack("!Q", len(data)) + data


def sha3(data):
    return hashlib.sha3_256(data).digest()


class Cursor:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, length):
        end = self.pos + length
        if end > len(self.data):
            raise ValueError("Truncated Tor protocol field")
        value = self.data[self.pos:end]
        self.pos = end
        return value

    def number(self, width):
        return int.from_bytes(self.take(width), "big")

    def end(self):
        if self.pos != len(self.data):
            raise ValueError("Unexpected trailing protocol data")


@cache
def crypto():
    name = ctypes.util.find_library("crypto")
    if not name:
        raise ValueError("Onion mode requires system OpenSSL libcrypto 3 or newer")
    lib = c.CDLL(name)
    ptr, size, integer = c.c_void_p, c.c_size_t, c.c_int
    declarations = {
        "EVP_PKEY_new_raw_public_key_ex": (ptr, [ptr, c.c_char_p, ptr, ptr, size]),
        "EVP_PKEY_new_raw_private_key_ex": (ptr, [ptr, c.c_char_p, ptr, ptr, size]),
        "EVP_PKEY_get_raw_public_key": (integer, [ptr, ptr, c.POINTER(size)]),
        "EVP_PKEY_CTX_new": (ptr, [ptr, ptr]),
        "EVP_PKEY_CTX_free": (None, [ptr]),
        "EVP_PKEY_free": (None, [ptr]),
        "EVP_PKEY_derive_init": (integer, [ptr]),
        "EVP_PKEY_derive_set_peer": (integer, [ptr, ptr]),
        "EVP_PKEY_derive": (integer, [ptr, ptr, c.POINTER(size)]),
        "EVP_MD_CTX_new": (ptr, []),
        "EVP_MD_CTX_free": (None, [ptr]),
        "EVP_DigestVerifyInit": (integer, [ptr, ptr, ptr, ptr, ptr]),
        "EVP_DigestVerify": (integer, [ptr, ptr, size, ptr, size]),
        "EVP_CIPHER_CTX_new": (ptr, []),
        "EVP_CIPHER_CTX_free": (None, [ptr]),
        "EVP_aes_128_ctr": (ptr, []),
        "EVP_aes_256_ctr": (ptr, []),
        "EVP_EncryptInit_ex": (integer, [ptr, ptr, ptr, ptr, ptr]),
        "EVP_EncryptUpdate": (integer, [ptr, ptr, c.POINTER(integer), ptr, integer]),
    }
    try:
        for symbol, (result, arguments) in declarations.items():
            operation = getattr(lib, symbol)
            operation.restype = result
            operation.argtypes = arguments
    except AttributeError as error:
        raise ValueError("Onion mode requires system OpenSSL libcrypto 3 or newer") from error
    return lib


def checked(result):
    if result != 1:
        raise ValueError("System cryptographic operation failed")


@contextmanager
def owned(pointer, release):
    if not pointer:
        raise ValueError("Could not allocate a cryptographic context")
    try:
        yield pointer
    finally:
        release(pointer)


def key(algorithm, raw, private=False):
    if len(raw) != 32:
        raise ValueError("Invalid curve key length")
    lib = crypto()
    new = lib.EVP_PKEY_new_raw_private_key_ex if private else lib.EVP_PKEY_new_raw_public_key_ex
    return owned(new(None, algorithm, None, raw, len(raw)), lib.EVP_PKEY_free)


class X25519:
    def __init__(self, secret=None):
        self.secret = secrets.token_bytes(32) if secret is None else secret
        public = c.create_string_buffer(32)
        size = c.c_size_t(32)
        with key(b"X25519", self.secret, True) as private:
            checked(crypto().EVP_PKEY_get_raw_public_key(private, public, c.byref(size)))
        self.public = public.raw

    def exchange(self, remote):
        lib = crypto()
        out = c.create_string_buffer(32)
        size = c.c_size_t(32)
        with key(b"X25519", self.secret, True) as private, key(b"X25519", remote) as peer:
            with owned(lib.EVP_PKEY_CTX_new(private, None), lib.EVP_PKEY_CTX_free) as ctx:
                checked(lib.EVP_PKEY_derive_init(ctx))
                checked(lib.EVP_PKEY_derive_set_peer(ctx, peer))
                checked(lib.EVP_PKEY_derive(ctx, out, c.byref(size)))
        if size.value != 32 or hmac.compare_digest(out.raw, bytes(32)):
            raise ValueError("Invalid X25519 shared secret")
        return out.raw


def ed_verify(signer, message, signature):
    if len(signature) != 64:
        raise ValueError("Invalid Ed25519 signature length")
    lib = crypto()
    with key(b"ED25519", signer) as public, owned(lib.EVP_MD_CTX_new(), lib.EVP_MD_CTX_free) as ctx:
        checked(lib.EVP_DigestVerifyInit(ctx, None, None, None, public))
        if lib.EVP_DigestVerify(ctx, signature, len(signature), message, len(message)) != 1:
            raise ValueError("Ed25519 signature verification failed")


def certificate(data, kind, signer, key_types=(1,), *, require_signer=True, now=None):
    fields = Cursor(data[:-64])
    if fields.number(1) != 1 or fields.number(1) != kind:
        raise ValueError("Unexpected Ed25519 certificate type")
    expires = fields.number(4) * 3600
    if expires <= (time.time() if now is None else now) or fields.number(1) not in key_types:
        raise ValueError("Expired certificate or invalid certified key type")
    subject = fields.take(32)
    found = False
    for _ in range(fields.number(1)):
        size, tag, flags = fields.number(2), fields.number(1), fields.number(1)
        value = fields.take(size)
        if tag == 4:
            if found or value != signer:
                raise ValueError("Unexpected certificate signer")
            found = True
        elif flags & 1:
            raise ValueError("Unknown critical certificate extension")
    fields.end()
    if require_signer and not found:
        raise ValueError("Missing certificate signer")
    ed_verify(signer, data[:-64], data[-64:])
    return subject


class CTR:
    def __init__(self, key_bytes, iv=bytes(16)):
        lib = crypto()
        if len(key_bytes) not in (16, 32) or len(iv) != 16:
            raise ValueError("Invalid AES-CTR parameters")
        cipher = lib.EVP_aes_128_ctr() if len(key_bytes) == 16 else lib.EVP_aes_256_ctr()
        self.lib = lib
        self.ctx = lib.EVP_CIPHER_CTX_new()
        if not self.ctx:
            raise ValueError("Could not allocate AES context")
        checked(lib.EVP_EncryptInit_ex(self.ctx, cipher, None, key_bytes, iv))

    def apply(self, data):
        out = c.create_string_buffer(len(data) + 16)
        size = c.c_int()
        checked(self.lib.EVP_EncryptUpdate(self.ctx, out, c.byref(size), data, len(data)))
        if size.value != len(data):
            raise ValueError("Incomplete AES-CTR output")
        return out.raw[:size.value]

    def __del__(self):
        if getattr(self, "ctx", None):
            self.lib.EVP_CIPHER_CTX_free(self.ctx)


# Extended Edwards coordinates. Both the point and the blinding factor here are public.
P = 2**255 - 19
ORDER = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
BASE = (b"(15112221349535400772501151409588531511454012693041857206046113283949847762202, "
        b"46316835694926478169428394003475163141307993866256225615783033603165251855960)")
IDENTITY = b"\x01" + bytes(31)


def ed_point(encoded):
    if len(encoded) != 32:
        raise ValueError("Invalid onion identity length")
    n = int.from_bytes(encoded, "little")
    sign, y = n >> 255, n & (2**255 - 1)
    if y >= P:
        raise ValueError("Noncanonical onion identity")
    y2 = y * y % P
    u = (y2 - 1) * pow(D * y2 + 1, -1, P) % P
    x = pow(u, (P + 3) // 8, P)
    if x*x % P != u:
        x = x * pow(2, (P - 1) // 4, P) % P
    if x*x % P != u or (not x and sign):
        raise ValueError("Invalid Edwards point")
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x*y % P


def add_points(left, right):
    x, y, z, t = left
    xx, yy, zz, tt = right
    a, b = (y-x)*(yy-xx) % P, (y+x)*(yy+xx) % P
    c, d = 2*D*t*tt % P, 2*z*zz % P
    e, f, g, h = b-a, d-c, d+c, b+a
    return e*f % P, g*h % P, f*g % P, e*h % P


def multiply(point, scalar):
    result = (0, 1, 1, 0)
    while scalar:
        if scalar & 1:
            result = add_points(result, point)
        point = add_points(point, point)
        scalar >>= 1
    x, y, z, _ = result
    inverse = pow(z, -1, P)
    return ((y*inverse % P) | ((x*inverse % P & 1) << 255)).to_bytes(32, "little")


def identity_point(identity):
    point = ed_point(identity)
    if identity == IDENTITY or multiply(point, ORDER) != IDENTITY:
        raise ValueError("Onion identity is outside the prime-order subgroup")
    return point


def blind(identity, period, length):
    point = identity_point(identity)
    nonce = b"key-blind" + struct.pack("!QQ", period, length)
    factor = bytearray(sha3(b"Derive temporary signing key\0" + identity + BASE + nonce))
    factor[0] &= 248
    factor[31] = (factor[31] & 63) | 64
    public = multiply(point, int.from_bytes(factor, "little"))
    subcredential = sha3(b"subcredential" + sha3(b"credential" + identity) + public)
    return public, subcredential
