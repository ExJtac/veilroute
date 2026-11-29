"""A single DNS A record for the isolated Linux VPN integration test."""

import errno
import socket
import struct
import sys


IP = "10.73.0.2"
QUESTION = b"\x08recovery\x09veilroute\x04test\0\0\x01\0\x01"
ANSWER = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + socket.inet_aton("192.0.2.42")


def message(ticket, *, response):
    header = struct.pack("!6H", ticket, 0x8180 if response else 0x0100, 1, int(response), 0, 0)
    return header + QUESTION + (ANSWER if response else b"")


def serve(sock):
    sock.bind((IP, 1053))
    print("DNS fixture listening", flush=True)
    while True:
        data, peer = sock.recvfrom(512)
        ticket = int.from_bytes(data[:2], "big")
        if data == message(ticket, response=False):
            print(f"query {ticket}", flush=True)
            sock.sendto(message(ticket, response=True), peer)


def probe(sock, ticket, online):
    sock.settimeout(1)
    try:
        sock.sendto(message(ticket, response=False), (IP, 53))
        data, peer = sock.recvfrom(512)
    except OSError as error:
        if not online and (isinstance(error, TimeoutError) or error.errno in
                           (errno.ENETDOWN, errno.ENETUNREACH, errno.EHOSTUNREACH)):
            return
        raise
    assert online and peer == (IP, 53) and data == message(ticket, response=True)


if __name__ == "__main__":
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if sys.argv[1] == "serve":
            serve(sock)
        else:
            probe(sock, int(sys.argv[1]), sys.argv[2] == "online")
