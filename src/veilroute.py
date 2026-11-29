#!/usr/bin/env python3
"""Veilroute command-line entry point."""

import argparse
import asyncio
import ipaddress
import http.client
import os
import signal
import sqlite3
import sys
import tomllib
from pathlib import Path

from transport import (
    Chain,
    endpoint,
    fingerprint,
    forwarding,
    proxying,
    serve,
    tls_context,
)
from tunnel import Tunnel, TunnelError, drop_sudo


async def listen_until_stopped(listen, handler, **options):
    stopped = asyncio.get_running_loop().create_future()

    async def handle(reader, writer):
        try:
            await handler(reader, writer)
        except TunnelError as error:
            # The listener owns a single TUN fd. Return local failures to its
            # owner so main closes the device instead of accepting more sessions.
            if not stopped.done():
                stopped.set_exception(error)

    async with serve(listen, handle, **options) as server:
        addresses = ", ".join(str(sock.getsockname()) for sock in server.sockets)
        print(f"Listening on {addresses}", file=sys.stderr, flush=True)
        await stopped


async def run(command, settings, directory, tunnel, fd, once=False):
    if command == "vpn-client":
        await tunnel.client(fd, Chain(settings, directory), once=once,
                            report=lambda message: print(message, file=sys.stderr, flush=True))
        return

    local = endpoint(settings, "listen")
    if command == "proxy":
        if not ipaddress.ip_address(local[0]).is_loopback:
            raise ValueError("The private-service proxy must listen on a loopback address")
        await listen_until_stopped(local, proxying(Chain(settings, directory)))
        return

    context = tls_context(settings["tls"], directory, server=True)
    client_pin = fingerprint(settings["tls"], "client_pin_sha256")
    if command == "forward":
        await listen_until_stopped(
            local, forwarding(endpoint(settings, "next")), context=context, client_pin=client_pin
        )
    else:
        await listen_until_stopped(
            local, tunnel.server_handler(fd), context=context, client_pin=client_pin, limit=1
        )


async def stop_on_term(*args):
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    loop.add_signal_handler(signal.SIGTERM, task.cancel)
    try:
        await run(*args)
    finally:
        loop.remove_signal_handler(signal.SIGTERM)


def main():
    parser = argparse.ArgumentParser(description="Authenticated IPv4 VPN, private relays and public v3 onion access")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("vpn-client", "vpn-server", "forward", "proxy"):
        command = commands.add_parser(name)
        command.add_argument("config", type=Path, help="Local TOML configuration")
        if name == "vpn-client":
            command.add_argument("--once", action="store_true", help="Exit on the first transport failure or disconnect")
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    get = commands.add_parser("onion-get", help="Fetch a v3 HTTP(S) onion URL read from stdin")
    socks = commands.add_parser("onion-socks", help="Serve v3 onion TCP connections over loopback SOCKS5")
    for command in (get, socks):
        command.add_argument("--state-dir", type=Path, default=state / "veilroute/onion",
                             help="Private directory for public relay data and persistent guard choices")
        transport = command.add_mutually_exclusive_group()
        transport.add_argument("--vpn-interface", help="TUN interface in the isolated VPN namespace (default vr0)")
        transport.add_argument("--tor-only", action="store_true", help="Use the current network for Tor without requiring a VPN")
    get.add_argument("--max-bytes", type=int, default=8 << 20, help="Maximum response size (default 8 MiB)")
    socks.add_argument("--port", type=int, default=9901, help="Local TCP port (default 9901, 0 selects an available port)")
    args = parser.parse_args()
    fd = None
    try:
        if args.command == "onion-get":
            from onion.client import run as onion_get
            return onion_get(args)
        if args.command == "onion-socks":
            from onion.socks import run as onion_socks
            return onion_socks(args)
        with args.config.open("rb") as config:
            settings = tomllib.load(config)
        tunnel = Tunnel(settings["tun"]) if args.command.startswith("vpn-") else None
        if tunnel:
            fd = tunnel.open()
            drop_sudo()
        asyncio.run(stop_on_term(args.command, settings, args.config.resolve().parent, tunnel, fd,
                                 getattr(args, "once", False)))
    except (KeyboardInterrupt, asyncio.CancelledError):
        return 130
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, http.client.HTTPException,
            asyncio.IncompleteReadError) as error:
        detail = str(error)
        if isinstance(error, tomllib.TOMLDecodeError):
            detail = "Invalid TOML configuration"
        if isinstance(error, asyncio.IncompleteReadError):
            detail = "The authenticated peer closed the connection"
        print(f"veilroute: {detail}", file=sys.stderr)
        return 1
    finally:
        if fd is not None:
            os.close(fd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
