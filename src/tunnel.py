"""Length-prefixed IPv4 packets carried by a single authenticated TLS stream."""

import asyncio
import ctypes
import fcntl
import ipaddress
import os
import pwd
import re
import socket
import struct
import sys
from contextlib import contextmanager

from transport import VPN_READY, send, until_either


CLONE_NEWNET = 0x40000000
TUNSETIFF = 0x400454CA
IFF_TUN_NO_PI = 0x0001 | 0x1000


def drop_sudo():
    if os.geteuid() != 0:
        return
    uid = int(os.environ.get("SUDO_UID", "0"))
    if uid <= 0:
        raise ValueError("Run VPN mode as an ordinary user or through sudo from an ordinary account")
    user = pwd.getpwuid(uid)
    os.initgroups(user.pw_name, user.pw_gid)
    os.setresgid(user.pw_gid, user.pw_gid, user.pw_gid)
    os.setresuid(uid, uid, uid)
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    if prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


@contextmanager
def network_namespace(name):
    if name is None:
        yield
        return
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
        raise ValueError("Invalid network namespace name")

    def enter(fd):
        if setns(fd, CLONE_NEWNET) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))

    setns = ctypes.CDLL(None, use_errno=True).setns
    setns.argtypes = (ctypes.c_int, ctypes.c_int)
    setns.restype = ctypes.c_int
    with open("/proc/self/ns/net", "rb") as current, open(f"/run/netns/{name}", "rb") as target:
        enter(target.fileno())
        try:
            yield
        finally:
            enter(current.fileno())


class Tunnel:
    def __init__(self, settings):
        self.interface = settings["interface"]
        self.namespace = settings.get("namespace")
        if not isinstance(settings["client_ip"], str):
            raise ValueError("client_ip must be an IPv4 address")
        self.client_ip = ipaddress.IPv4Address(settings["client_ip"]).packed
        self.mtu = settings.get("mtu", 1280)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", self.interface):
            raise ValueError("Invalid TUN interface name")
        if type(self.mtu) is not int or not 576 <= self.mtu <= 1500:
            raise ValueError("TUN mtu must be an integer from 576 to 1500")

    def open(self):
        if sys.platform != "linux":
            raise ValueError("VPN mode requires Linux and a configured TUN interface")
        with network_namespace(self.namespace):
            socket.if_nametoindex(self.interface)
            fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
            try:
                request = struct.pack("16sH22x", self.interface.encode(), IFF_TUN_NO_PI)
                fcntl.ioctl(fd, TUNSETIFF, request)
            except BaseException:
                os.close(fd)
                raise
            return fd

    def packet_allowed(self, packet, *, from_client):
        if not 20 <= len(packet) <= self.mtu or packet[0] >> 4 != 4:
            return False
        header_size = (packet[0] & 15) * 4
        if not 20 <= header_size <= len(packet):
            return False
        if int.from_bytes(packet[2:4], "big") != len(packet):
            return False
        address_offset = 12 if from_client else 16
        return packet[address_offset:address_offset + 4] == self.client_ip

    async def exchange(self, fd, reader, writer, *, client):
        async def from_tun():
            while True:
                packet = await tun_io(fd, write=False, operation=os.read, args=(fd, self.mtu + 1))
                if not packet:
                    raise ConnectionError("TUN interface closed")
                if self.packet_allowed(packet, from_client=client):
                    await send(writer, struct.pack("!H", len(packet)) + packet)

        async def to_tun():
            while True:
                length = struct.unpack("!H", await reader.readexactly(2))[0]
                if not 20 <= length <= self.mtu:
                    raise ConnectionError("Invalid VPN packet length")
                packet = await reader.readexactly(length)
                if not self.packet_allowed(packet, from_client=not client):
                    raise ConnectionError("VPN packet address or header is invalid")
                written = await tun_io(fd, write=True, operation=os.write, args=(fd, packet))
                if written != len(packet):
                    raise ConnectionError("Incomplete write to TUN interface")

        await until_either(from_tun(), to_tun())

    def server_handler(self, fd):
        async def handle(reader, writer):
            # Discard traffic queued for a disconnected peer before opening a new session.
            for _ in range(512):
                try:
                    if not os.read(fd, self.mtu + 1):
                        raise ConnectionError("TUN interface closed")
                except BlockingIOError:
                    break
            else:
                raise ConnectionError("TUN input queue is still busy")
            await send(writer, VPN_READY)
            await self.exchange(fd, reader, writer, client=False)

        return handle


async def tun_io(fd, *, write, operation, args):
    loop = asyncio.get_running_loop()
    while True:
        try:
            return operation(*args)
        except BlockingIOError:
            ready = loop.create_future()
            watch = loop.add_writer if write else loop.add_reader
            unwatch = loop.remove_writer if write else loop.remove_reader

            def wake():
                unwatch(fd)
                if not ready.done():
                    ready.set_result(None)

            watch(fd, wake)
            try:
                await ready
            finally:
                unwatch(fd)
