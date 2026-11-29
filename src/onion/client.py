"""The public onion GET entry point and its transport boundary."""

import getpass
import os
from pathlib import Path
import re
import socket
import sys
import time
from contextlib import closing

from .circuit import Link
from .directory import load_directory, select_guards, state_database
from .service import Target, fetch_service


def protected_namespace(interface):
    if sys.platform != "linux" or not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", interface):
        raise ValueError("Use a Linux VPN namespace, or select --tor-only explicitly")
    if {name for _, name in socket.if_nameindex()} != {"lo", interface}:
        raise ValueError("Start onion-get in a namespace containing only loopback and the VPN TUN interface")
    device = Path("/sys/class/net") / interface
    flags = device / "tun_flags"
    if not flags.is_file() or not int(flags.read_text().strip(), 0) & 1:
        raise ValueError("The selected network interface must be a Linux TUN device")
    if (device / "carrier").read_text().strip() != "1":
        raise ConnectionError("The VPN tunnel is down")


def run(args):
    if os.geteuid() == 0:
        raise ValueError("Run onion-get as your ordinary user inside the selected network namespace")
    if sys.stdout.isatty():
        raise ValueError("Redirect stdout to a file for the onion response body")
    if not 1 <= args.max_bytes <= 64 << 20:
        raise ValueError("--max-bytes must be between 1 and 67108864")
    if sys.stdin.isatty():
        url = getpass.getpass("Onion URL: ")
    else:
        url = sys.stdin.buffer.readline(8194).removesuffix(b"\n").removesuffix(b"\r").decode("ascii")
    target = Target.parse(url)
    if not args.tor_only:
        protected_namespace(args.vpn_interface or "vr0")

    def notify(message):
        print(message, file=sys.stderr, flush=True)

    with closing(state_database(args.state_dir, tor_only=args.tor_only)) as db:
        directory = load_directory(db, notify)
        candidates = select_guards(db, directory)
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
    with closing(link):
        body = fetch_service(link, directory, target, args.max_bytes, notify)
    sys.stdout.buffer.write(body)
    return 0
