#!/usr/bin/env python3
"""Veilroute command-line entry point."""

import argparse
import asyncio
import ipaddress
import os
import signal
import sys
import tomllib
from pathlib import Path

from transport import (
    VPN_READY,
    Chain,
    endpoint,
    fingerprint,
    forwarding,
    proxying,
    serve,
    tls_context,
)
from tunnel import Tunnel, drop_sudo


async def listen_until_stopped(listen, handler, **options):
    async with serve(listen, handler, **options) as server:
        addresses = ", ".join(str(sock.getsockname()) for sock in server.sockets)
        print(f"Listening on {addresses}", file=sys.stderr, flush=True)
        await asyncio.Future()


async def run(command, settings, directory, tunnel, fd):
    if command == "vpn-client":
        async with Chain(settings, directory).connect(VPN_READY) as (reader, writer):
            print("VPN peer authenticated", file=sys.stderr, flush=True)
            await tunnel.exchange(fd, reader, writer, client=True)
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
    parser = argparse.ArgumentParser(description="Authenticated IPv4 VPN and private TLS relays")
    parser.add_argument("command", choices=("vpn-client", "vpn-server", "forward", "proxy"))
    parser.add_argument("config", type=Path, help="Path to a local TOML configuration")
    args = parser.parse_args()
    fd = None
    try:
        with args.config.open("rb") as config:
            settings = tomllib.load(config)
        tunnel = Tunnel(settings["tun"]) if args.command.startswith("vpn-") else None
        if tunnel:
            fd = tunnel.open()
            drop_sudo()
        asyncio.run(stop_on_term(args.command, settings, args.config.resolve().parent, tunnel, fd))
    except (KeyboardInterrupt, asyncio.CancelledError):
        return 130
    except (OSError, ValueError, KeyError, TypeError, asyncio.IncompleteReadError) as error:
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
