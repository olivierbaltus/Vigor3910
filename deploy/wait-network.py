"""Wait for this Pi's local address/routes, independently of remote uptime."""
import argparse
import errno
import ipaddress
import socket
import sys
import time
import tomllib
from pathlib import Path


def check_network(address, peers):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((address, 0))
    for peer in peers:
        # A UDP connect resolves the local route without sending a packet.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
            route.bind((address, 0))
            route.connect((peer, 1))
            if ipaddress.ip_address(route.getsockname()[0]).is_unspecified:
                raise OSError(errno.ENETUNREACH, "no source address")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--camera", type=Path)
    parser.add_argument("--peer", type=ipaddress.IPv4Address, action="append", default=[])
    parser.add_argument("--timeout", type=float, default=60)
    args = parser.parse_args()
    address = "0.0.0.0"
    peers = list(map(str, args.peer))
    if args.camera:
        with args.camera.open("rb") as stream:
            config = tomllib.load(stream)
        address = str(ipaddress.IPv4Address(config["journal"]["host"]))
        for section in ("camera", "ftp"):
            host = config.get(section, {}).get("host")
            try:
                peers.append(str(ipaddress.IPv4Address(host)))
            except ipaddress.AddressValueError:
                # Only check configured IPv4 routes. Leave DNS to the service.
                continue
    elif not peers:
        parser.error("--camera or --peer is required")
    start = time.monotonic()
    while True:
        try:
            check_network(address, peers)
            print(f"Local network ready after {time.monotonic() - start:.2f} s")
            return 0
        except OSError as error:
            if time.monotonic() - start >= args.timeout:
                print(f"Network unavailable ({error.strerror})", file=sys.stderr)
                return 1
            time.sleep(0.25)


if __name__ == "__main__":
    sys.exit(main())
