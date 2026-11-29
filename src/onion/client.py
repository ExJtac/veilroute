"""Shared onion connections and the HTTP GET entry point."""

import getpass
import os
from pathlib import Path
import re
import socket
import sys
import time
from contextlib import closing, contextmanager
from threading import Lock

from .circuit import Link
from .directory import load_directory, select_guards, state_database
from .http import ServiceTLS, request
from .service import Target, open_service


def protected_namespace(interface):
    if sys.platform != "linux" or not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", interface):
        raise ValueError("Use a Linux VPN namespace, or select --tor-only explicitly")
    if {name for _, name in socket.if_nameindex()} != {"lo", interface}:
        raise ValueError("Use a namespace containing only loopback and the VPN TUN interface")
    device = Path("/sys/class/net") / interface
    flags = device / "tun_flags"
    if not flags.is_file() or not int(flags.read_text().strip(), 0) & 1:
        raise ValueError("The selected network interface must be a Linux TUN device")
    if (device / "carrier").read_text().strip() != "1":
        raise ConnectionError("The VPN tunnel is down")


def notify(message):
    print(message, file=sys.stderr, flush=True)


class OnionClient:
    def __init__(self, args, report=notify):
        if os.geteuid() == 0:
            raise ValueError("Run the onion client as your ordinary user")
        self.state_dir = args.state_dir
        self.interface = None if args.tor_only else (args.vpn_interface or "vr0")
        self.report = report
        self.directory = None
        self.guards = ()
        self.lock = Lock()

    def check_network(self):
        if self.interface is not None:
            protected_namespace(self.interface)

    def network(self):
        # A proxy can accept several requests during cold bootstrap. Publish the
        # directory and matching guard choices together, once per fresh consensus.
        with self.lock:
            self.check_network()
            if self.directory is None or not self.directory.valid <= time.time() < self.directory.fresh:
                with closing(state_database(self.state_dir, tor_only=self.interface is None)) as db:
                    directory = load_directory(db, self.report)
                    guards = select_guards(db, directory)
                self.directory, self.guards = directory, guards
            return self.directory, self.guards

    @contextmanager
    def connect(self, target):
        directory, candidates = self.network()
        deadline = time.monotonic() + 180
        last_error = None
        for guard in candidates:
            try:
                link = Link(guard, deadline)
                break
            except (OSError, ValueError) as failure:
                last_error = failure
        else:
            raise ConnectionError(f"Could not authenticate a stored Tor guard: {last_error}")
        with closing(link), open_service(link, directory, target, self.report) as stream:
            try:
                self.check_network()
                yield stream
            except (OSError, ValueError):
                link.close()
                raise


def run(args):
    client = OnionClient(args)
    if sys.stdout.isatty():
        raise ValueError("Redirect stdout to a file for the onion response body")
    if not 1 <= args.max_bytes <= 64 << 20:
        raise ValueError("--max-bytes must be between 1 and 67108864")
    if sys.stdin.isatty():
        url = getpass.getpass("Onion URL: ")
    else:
        url = sys.stdin.buffer.readline(8194).removesuffix(b"\n").removesuffix(b"\r").decode("ascii")
    target = Target.parse(url)
    with client.connect(target) as stream:
        if target.tls:
            stream = ServiceTLS(stream, target.hostname)
        message = (f"GET {target.resource} HTTP/1.1\r\nHost: {target.authority}\r\n"
                   "Accept-Encoding: identity\r\nConnection: close\r\n\r\n").encode("ascii")
        body = request(stream, message, args.max_bytes)
    sys.stdout.buffer.write(body)
    return 0
