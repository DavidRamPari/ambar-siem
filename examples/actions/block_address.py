#!/usr/bin/env python3
"""Blocks an address in nftables when Ámbar asks for it.

Ámbar sends a signed webhook each time that a person approves an action (docs/ARCHITECTURE.md,
7.6). This is the other side of one of them: a small server for the machine that has the
firewall, with nothing but the standard library of Python 3.9 or later. It is an example to begin
from. Read it before you run it, because it runs as root.

What it needs in nftables, once:

    nft add table inet ambar
    nft add set inet ambar blocked4 '{ type ipv4_addr; flags timeout; }'
    nft add set inet ambar blocked6 '{ type ipv6_addr; flags timeout; }'
    nft add chain inet ambar input '{ type filter hook input priority -10; }'
    nft add rule inet ambar input ip saddr @blocked4 drop
    nft add rule inet ambar input ip6 saddr @blocked6 drop

On a router, a chain with "hook forward" protects what is behind it too.

How to run it, with the key that Ámbar shows when the action is added:

    AMBAR_KEY='whsec_...' ./block_address.py --listen 192.168.1.1:9400 --never 192.168.1.0/24

--dry-run says what it would do and does nothing. To let an address in again before its time:

    nft delete element inet ambar blocked4 '{ 203.0.113.77 }'
"""

import argparse
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 64 * 1024
# A message that is older, or of the future, could be one that somebody kept.
MAX_AGE_SECONDS = 5 * 60
# For how long the ids that were done are remembered.
REMEMBER_SECONDS = 24 * 60 * 60


class Refused(Exception):
    """A message that is not done. Ámbar tries again after a 5xx, and not after a 4xx."""

    def __init__(self, status, why):
        super().__init__(why)
        self.status = status


def log(text):
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {text}", flush=True)


def read_key(text):
    """The bytes of a key as Ámbar shows it, whsec_ and then base64."""
    try:
        if not text.startswith("whsec_"):
            raise ValueError
        key = base64.b64decode(text[len("whsec_") :], validate=True)
    except (ValueError, binascii.Error):
        sys.exit("AMBAR_KEY has to be the key that Ámbar shows, which begins with whsec_")
    if len(key) < 24:
        sys.exit("AMBAR_KEY is too short to be the key of an action")
    return key


def check_signature(key, headers, body, now):
    """That Ámbar wrote it, and wrote it now (https://www.standardwebhooks.com)."""
    message_id = headers.get("webhook-id", "")
    timestamp = headers.get("webhook-timestamp", "")
    if not re.fullmatch(r"msg_[0-9A-Za-z-]{1,64}", message_id):
        raise Refused(401, "it has no id")
    if not re.fullmatch(r"[0-9]{1,12}", timestamp) or abs(now - int(timestamp)) > MAX_AGE_SECONDS:
        raise Refused(401, "it is not of now")
    signed = f"{message_id}.{timestamp}.".encode() + body
    expected = b"v1," + base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest())
    given = headers.get("webhook-signature", "").encode("utf-8", "replace").split(b" ")
    # Compared in the same time whatever is wrong, so that nobody finds it out by trying.
    if not any([hmac.compare_digest(expected, one) for one in given]):
        raise Refused(401, "its signature is not good")
    return message_id


def read_address(body, never, private_too):
    """The address to block. It was in a log, so somebody from outside may have written it."""
    try:
        target = json.loads(body)["data"]["target"]
        kind, name = target["kind"], target["name"]
    except (ValueError, KeyError, TypeError):
        raise Refused(422, "it is not an action") from None
    if kind != "address" or not isinstance(name, str) or "%" in name:
        raise Refused(422, "it is not for an address")
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        raise Refused(422, "what it is for is not an address") from None
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        raise Refused(422, f"{address} is never blocked")
    if not private_too and not address.is_global:
        raise Refused(422, f"{address} is not of the internet; --private-too blocks it")
    if any(address in network for network in never):
        raise Refused(422, f"{address} is in what --never names")
    return address


def block(address, hours, dry_run):
    """Puts it in the set of its kind. A list of arguments: no shell reads any of them."""
    command = [
        "nft",
        "add",
        "element",
        "inet",
        "ambar",
        f"blocked{address.version}",
        f"{{ {address} timeout {hours}h }}",
    ]
    if dry_run:
        log("would run: " + " ".join(command))
        return
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise Refused(500, f"nft did not run: {problem}") from None
    if done.returncode != 0:
        raise Refused(500, f"nft says: {done.stderr.strip()}")
    log(f"blocked {address} for {hours} hours")


def make_handler(key, options):
    done = {}
    one_at_a_time = threading.Lock()

    def do(headers, body):
        now = time.time()
        message_id = check_signature(key, headers, body, now)
        if json.loads(body).get("type") == "test":
            log("a test of Ámbar")
            return
        address = read_address(body, options.never, options.private_too)
        with one_at_a_time:
            for old in [one for one, at in done.items() if now - at > REMEMBER_SECONDS]:
                del done[old]
            # The same approval comes twice when the first answer was lost on its way.
            if message_id in done:
                log(f"{address} was asked for by {message_id} before")
                return
            block(address, options.hours, options.dry_run)
            done[message_id] = now

    class Handler(BaseHTTPRequestHandler):
        # Whoever connects and says nothing does not stay.
        timeout = 10
        server_version = "block-address"
        sys_version = ""

        def do_POST(self):
            status = 204
            try:
                length = self.headers.get("Content-Length", "")
                if not re.fullmatch(r"[0-9]{1,9}", length) or int(length) > MAX_BODY_BYTES:
                    raise Refused(413, "it is too long, or does not say how long it is")
                do(self.headers, self.rfile.read(int(length)))
            except Refused as why:
                status = why.status
                log(f"refused with {status}: {why}")
            except (ValueError, AttributeError):
                status = 400
                log("refused with 400: it is not JSON")
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    return Handler


def read_options():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--listen", default="127.0.0.1:9400", metavar="ADDRESS:PORT")
    parser.add_argument("--hours", type=int, default=24, help="for how long (24)")
    parser.add_argument(
        "--never",
        action="append",
        default=[],
        type=ipaddress.ip_network,
        metavar="NETWORK",
        help="a network that is never blocked; it can be given several times",
    )
    parser.add_argument(
        "--private-too", action="store_true", help="also addresses that are not of the internet"
    )
    parser.add_argument("--dry-run", action="store_true", help="only say what it would do")
    options = parser.parse_args()
    if not 1 <= options.hours <= 24 * 365:
        parser.error("--hours goes from 1 to 8760")
    return options


def main():
    options = read_options()
    key = read_key(os.environ.get("AMBAR_KEY", ""))
    host, _, port = options.listen.rpartition(":")
    server = ThreadingHTTPServer((host.strip("[]"), int(port)), make_handler(key, options))
    log(f"listening on {server.server_address[0]}:{server.server_address[1]}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
