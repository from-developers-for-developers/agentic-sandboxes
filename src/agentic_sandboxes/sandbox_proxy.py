#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""agbox's outbound proxy, installed in the sandbox image as /usr/local/bin/agbox-proxy.

In a strict sandbox it is the only process that may connect to the internet
(the firewall lets only its user out), and it connects only to the domains on
the list mounted read-only at /run/agbox/outbound/domains. That list is
re-read whenever it changes, so `agbox allow` on the host applies at once.

HTTPS is not decrypted: the proxy sees the domain a connection is for, not
what is sent. Standard library only; it runs on whatever Python the image has.

It also answers the sandbox's DNS lookups (the firewall sends every other
user's DNS traffic to it): only names of one label, the sandbox's services
and containers (`mysql`), and with host access `host.docker.internal`. A
lookup of any other name could carry data to whoever runs that name's DNS
server, without a connection ever being made; the proxy resolves the domains
it connects to itself.

  agbox-proxy serve               run the proxy (as its own user, from the entrypoint)
  agbox-proxy wait                return once the proxy accepts connections
  agbox-proxy connect HOST PORT   tunnel stdin/stdout through it (ssh ProxyCommand)
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import select
import socket
import socketserver
import sys
import threading
import time
from collections.abc import Iterable
from pathlib import Path

LISTEN = ("127.0.0.1", 3128)
MAX_PORT = 65535
LIST_FILE = "/run/agbox/outbound/domains"
BLOCKED_LOG = "/run/agbox-proxy/blocked"
HEAD_LIMIT = 64 * 1024
IDLE_LIMIT = 3600
# `connect HOST PORT`
CONNECT_ARGS = 3
# What a host name may contain: anything else (control characters, spaces)
# is refused before it is logged or looked up.
HOST_CHARS = re.compile(r"^[A-Za-z0-9._:\[\]-]+$")
# Request headers about the connection: the proxy sets its own.
HOP_HEADERS = (
    "connection:",
    "keep-alive:",
    "proxy-connection:",
    "proxy-authorization:",
)
HTTP_PORT = 80
DNS_LISTEN = ("127.0.0.1", 3053)
RESOLV_CONF = "/etc/resolv.conf"
DNS_HEADER = 12
DNS_TIMEOUT = 5
MAX_LABEL = 63
# A service or container name: one label.
SERVICE_NAME = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
HOST_NAMES = ("host.docker.internal", "gateway.docker.internal")


class Rules:
    """The allowed and denied domains, reloaded when the list file changes.

    A line `example.com` allows it and its subdomains; `-gist.example.com`
    denies that name and its subdomains even when a parent is allowed. Hosts
    that resolve into the sandbox's own networks (its services) are allowed.
    """

    def __init__(
        self, path: str, local_nets: Iterable[str] = (), blocked: Iterable[str] = ()
    ) -> None:
        self.path = path
        self.local = [ipaddress.ip_network(n, strict=False) for n in local_nets]
        # The host and the networks' gateways: never, even in a local network.
        self.blocked = {ipaddress.ip_address(ip) for ip in blocked}
        self.stamp: tuple[int, int, int] | None = None
        self.allowed: frozenset[str] = frozenset()
        self.denied: frozenset[str] = frozenset()
        self.lock = threading.Lock()

    def reload(self) -> None:
        try:
            info = Path(self.path).stat()
            stamp = (info.st_ino, info.st_mtime_ns, info.st_size)
        except OSError:
            stamp = None
        if stamp == self.stamp:
            return
        allowed: set[str] = set()
        denied: set[str] = set()
        if stamp is not None:
            try:
                lines = Path(self.path).read_text(encoding="utf-8").splitlines()
            except OSError:
                return  # keep the last good list
            for line in lines:
                line = line.strip().lower().rstrip(".")
                if not line or line.startswith("#"):
                    continue
                (denied if line.startswith("-") else allowed).add(line.lstrip("-"))
        with self.lock:
            self.allowed, self.denied, self.stamp = (
                frozenset(allowed),
                frozenset(denied),
                stamp,
            )

    def address(self, host: str) -> str | None:
        """Where to connect for `host`, or None when it is not allowed."""
        self.reload()
        host = host.lower().rstrip(".")
        if not host:
            return None
        if _matches(host, self.denied):
            return None
        if _matches(host, self.allowed):
            return host
        # A service of the sandbox (e.g. `mysql`), asked for through the proxy.
        # Connect to the address checked here, never to a second lookup.
        # Only an address or a one-label name is looked up: the lookup of any
        # other name would carry it to that name's DNS server, refused or not.
        if not (SERVICE_NAME.match(host) or _is_address(host)):
            return None
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            return None
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip in self.blocked:
                return None
            if any(ip in net for net in self.local):
                return str(ip)
        return None


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _matches(host: str, domains: Iterable[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def split_host_port(text: str, default: int) -> tuple[str, int]:
    if text.startswith("["):  # [::1]:443
        host, _, rest = text[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port = text.rpartition(":") if text.count(":") == 1 else (text, "", "")
    try:
        return host, int(port) if port else default
    except ValueError:
        return host, -1


class Handler(socketserver.BaseRequestHandler):
    rules: Rules  # set by serve()
    log_lock = threading.Lock()

    def handle(self) -> None:
        client = self.request
        client.settimeout(30)
        head = b""
        try:
            while b"\r\n\r\n" not in head:
                chunk = client.recv(65536)
                if not chunk:
                    return
                head += chunk
                if len(head) > HEAD_LIMIT:
                    self.reply(400, "request head too large")
                    return
        except OSError:
            return
        header, rest = head.split(b"\r\n\r\n", 1)
        lines = header.decode("latin-1").split("\r\n")
        try:
            method, target, version = lines[0].split(" ", 2)
        except ValueError:
            self.reply(400, "not an HTTP proxy request")
            return
        tunnel = method.upper() == "CONNECT"
        if tunnel:
            host, port = split_host_port(target, 443)
        elif target.lower().startswith("http://"):
            authority, _, path = target[7:].partition("/")
            host, port = split_host_port(authority, 80)
            path = "/" + path
        else:
            self.reply(400, "only CONNECT and http:// requests")
            return
        if not 0 < port <= MAX_PORT:
            self.reply(400, "bad port")
            return
        if not HOST_CHARS.match(host):
            self.reply(400, "bad host name")
            return
        body_length = 0
        if not tunnel:
            if any(line[:1] in (" ", "\t") for line in lines[1:]):
                # Folded lines continue the previous header: the upstream may
                # join them into a header the proxy never checked.
                self.reply(400, "folded header lines")
                return
            fields = _fields(lines[1:])
            if _repeated(lines[1:]) & {"host", "content-length"}:
                # The upstream may read the other copy than the one checked.
                self.reply(400, "repeated Host or Content-Length header")
                return
            stated = fields.get("host")
            if stated is not None and _authority(stated, 80) != (
                host.lower().rstrip("."),
                port,
            ):
                # The upstream would serve the Host header's site, not the
                # one checked here.
                self.reply(400, "the Host header does not match the request")
                return
            if "transfer-encoding" in fields:
                self.reply(400, "chunked request bodies only over https")
                return
            try:
                body_length = int(fields.get("content-length", "0"))
            except ValueError:
                body_length = -1
            if body_length < 0:
                self.reply(400, "bad Content-Length")
                return

        address = self.rules.address(host)
        if address is None:
            self.log_blocked(host)
            self.reply(
                403,
                f"{host} is not on this sandbox's outbound list. "
                f"On your machine: agbox allow {host}",
            )
            return
        try:
            upstream = socket.create_connection((address, port), timeout=15)
        except OSError as error:
            self.reply(502, f"could not connect to {host}:{port} ({error})")
            return
        client.settimeout(None)
        upstream.settimeout(None)
        try:
            if tunnel:
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)
            else:
                headers = [
                    h for h in lines[1:] if not h.lower().startswith(HOP_HEADERS)
                ]
                if "host" not in _fields(lines[1:]):
                    name = f"[{host}]" if ":" in host else host
                    headers.append(
                        f"Host: {name}" + (f":{port}" if port != HTTP_PORT else "")
                    )
                # One request per connection: every request is checked.
                headers.append("Connection: close")
                request = (
                    f"{method} {path} {version}\r\n"
                    + "".join(h + "\r\n" for h in headers)
                    + "\r\n"
                )
                upstream.sendall(request.encode("latin-1"))
                forward_body(client, upstream, rest, body_length)
        except OSError:
            client.close()
            upstream.close()
            return
        if tunnel:
            splice(client, upstream)
        else:
            relay_response(upstream, client)

    def reply(self, status: int, message: str) -> None:
        reason = {400: "Bad Request", 403: "Forbidden", 502: "Bad Gateway"}[status]
        body = f"agbox: {message}\n".encode()
        with contextlib.suppress(OSError):
            self.request.sendall(
                f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )

    def log_blocked(self, host: str) -> None:
        with self.log_lock, contextlib.suppress(OSError):  # noqa: SIM117
            with Path(BLOCKED_LOG).open("a", encoding="utf-8") as handle:
                handle.write(f"{int(time.time())} {host}\n")


def _fields(header_lines: Iterable[str]) -> dict[str, str]:
    """Header names (lower case) and values; the first of a repeated one."""
    fields: dict[str, str] = {}
    for line in header_lines:
        name, sep, value = line.partition(":")
        if sep:
            fields.setdefault(name.strip().lower(), value.strip())
    return fields


def _repeated(header_lines: Iterable[str]) -> set[str]:
    """Header names (lower case) given more than once."""
    seen: set[str] = set()
    repeated: set[str] = set()
    for line in header_lines:
        name, sep, _ = line.partition(":")
        if sep:
            name = name.strip().lower()
            (repeated if name in seen else seen).add(name)
    return repeated


def _authority(text: str, default: int) -> tuple[str, int]:
    host, port = split_host_port(text, default)
    return host.lower().rstrip("."), port


def forward_body(
    client: socket.socket, upstream: socket.socket, start: bytes, length: int
) -> None:
    """Send exactly `length` bytes of request body; what follows (another
    request on the same connection) is not sent."""
    data = start[:length]
    upstream.sendall(data)
    left = length - len(data)
    while left > 0:
        chunk = client.recv(min(left, 65536))
        if not chunk:
            raise OSError("client closed during the request body")
        upstream.sendall(chunk)
        left -= len(chunk)


def relay_response(upstream: socket.socket, client: socket.socket) -> None:
    """Pass the response on, saying the connection closes after it, then close
    both: the client cannot send a second, unchecked request."""
    try:
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = upstream.recv(65536)
            if not chunk:
                client.sendall(head)
                return
            head += chunk
            if len(head) > HEAD_LIMIT:
                return
        header, rest = head.split(b"\r\n\r\n", 1)
        lines = header.split(b"\r\n")
        kept = [lines[0]] + [
            line
            for line in lines[1:]
            if not line.lower().startswith((b"connection:", b"keep-alive:"))
        ]
        client.sendall(b"\r\n".join(kept) + b"\r\nConnection: close\r\n\r\n" + rest)
        upstream.settimeout(IDLE_LIMIT)
        while True:
            chunk = upstream.recv(65536)
            if not chunk:
                return
            client.sendall(chunk)
    except OSError:
        pass
    finally:
        client.close()
        upstream.close()


def splice(a: socket.socket, b: socket.socket) -> None:
    try:
        while True:
            ready, _, _ = select.select([a, b], [], [], IDLE_LIMIT)
            if not ready:
                return
            for sock in ready:
                data = sock.recv(65536)
                if not data:
                    return
                (b if sock is a else a).sendall(data)
    except OSError:
        pass
    finally:
        a.close()
        b.close()


def dns_question(message: bytes) -> tuple[str, int] | None:
    """The name a DNS query asks about and where its question ends; None for
    anything but a plain query with one question."""
    if len(message) < DNS_HEADER:
        return None
    flags = int.from_bytes(message[2:4], "big")
    if flags & 0x8000 or (flags >> 11) & 0xF:  # a response, or not a query
        return None
    if int.from_bytes(message[4:6], "big") != 1:
        return None
    labels = []
    pos = DNS_HEADER
    while True:
        if pos >= len(message):
            return None
        length = message[pos]
        pos += 1
        if length == 0:
            break
        if length > MAX_LABEL or pos + length > len(message):  # pointers, overlong
            return None
        labels.append(message[pos : pos + length].decode("latin-1"))
        pos += length
    if pos + 4 > len(message):
        return None
    return ".".join(labels).lower(), pos + 4


def dns_allowed(name: str, host_access: bool) -> bool:
    if SERVICE_NAME.match(name):
        return True
    return host_access and name in HOST_NAMES


def dns_refusal(message: bytes, end: int) -> bytes:
    """ "No such name" for the query, echoing its id and question."""
    flags = int.from_bytes(message[2:4], "big")
    # A response; recursion desired as asked, and available; NXDOMAIN.
    flags = 0x8000 | (flags & 0x0100) | 0x0080 | 3
    return (
        message[:2]
        + flags.to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + bytes(6)
        + message[DNS_HEADER:end]
    )


def upstream_dns(path: str = RESOLV_CONF) -> str:
    """The sandbox's DNS server (Docker's), from resolv.conf."""
    with contextlib.suppress(OSError):
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if parts[:1] == ["nameserver"] and len(parts) > 1:
                return parts[1]
    return "127.0.0.11"


class Dns:
    """Answers allowed lookups by asking the sandbox's DNS server, and
    refuses the rest."""

    def __init__(self, upstream: str, host_access: bool, port: int = 53) -> None:
        self.upstream = (upstream, port)
        self.host_access = host_access

    def answer(self, message: bytes, tcp: bool) -> bytes | None:
        question = dns_question(message)
        if question is None:
            return None
        name, end = question
        if not dns_allowed(name, self.host_access):
            return dns_refusal(message, end)
        try:
            if tcp:
                with socket.create_connection(
                    self.upstream, timeout=DNS_TIMEOUT
                ) as upstream:
                    upstream.sendall(len(message).to_bytes(2, "big") + message)
                    length = int.from_bytes(_read(upstream, 2), "big")
                    return _read(upstream, length)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
                upstream.settimeout(DNS_TIMEOUT)
                upstream.sendto(message, self.upstream)
                return upstream.recv(65535)
        except OSError:
            return None


def _read(sock: socket.socket, length: int) -> bytes:
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise OSError("closed")
        data += chunk
    return data


class DnsUdpHandler(socketserver.BaseRequestHandler):
    dns: Dns  # set by serve()

    def handle(self) -> None:
        message, sock = self.request
        reply = self.dns.answer(message, tcp=False)
        if reply is not None:
            with contextlib.suppress(OSError):
                sock.sendto(reply, self.client_address)


class DnsTcpHandler(socketserver.BaseRequestHandler):
    dns: Dns  # set by serve()

    def handle(self) -> None:
        client = self.request
        client.settimeout(DNS_TIMEOUT)
        try:
            while True:
                header = client.recv(2, socket.MSG_WAITALL)
                if len(header) < 2:  # noqa: PLR2004
                    return
                message = _read(client, int.from_bytes(header, "big"))
                reply = self.dns.answer(message, tcp=True)
                if reply is None:
                    return
                client.sendall(len(reply).to_bytes(2, "big") + reply)
        except OSError:
            return


class DnsUdpServer(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve() -> None:
    Handler.rules = Rules(
        LIST_FILE,
        os.environ.get("AGBOX_LOCAL_NETS", "").split(),
        os.environ.get("AGBOX_BLOCKED_IPS", "").split(),
    )
    dns = Dns(upstream_dns(), os.environ.get("AGBOX_HOST_ACCESS") == "1")
    DnsUdpHandler.dns = DnsTcpHandler.dns = dns
    for server in (
        DnsUdpServer(DNS_LISTEN, DnsUdpHandler),
        Server(DNS_LISTEN, DnsTcpHandler),
    ):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    with Server(LISTEN, Handler) as server:
        server.serve_forever()


def wait(seconds: float = 10) -> None:
    deadline = time.monotonic() + seconds
    while True:
        try:
            socket.create_connection(LISTEN, timeout=1).close()
            socket.create_connection(DNS_LISTEN, timeout=1).close()
            return
        except OSError:
            if time.monotonic() > deadline:
                sys.exit("agbox: the outbound proxy did not start")
            time.sleep(0.05)


def connect(host: str, port: str) -> None:
    sock = socket.create_connection(LISTEN)
    sock.sendall(
        f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode()
    )
    response = b""
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            sys.exit("agbox: the outbound proxy closed the connection")
        response += chunk
    head, _, extra = response.partition(b"\r\n\r\n")
    if head.split(b" ")[1:2] != [b"200"]:
        sys.stderr.write(
            extra.decode(errors="replace") or head.decode(errors="replace") + "\n"
        )
        sys.exit(1)
    if extra:
        os.write(1, extra)
    inputs = [0, sock.fileno()]
    while True:
        ready, _, _ = select.select(inputs, [], [])
        if 0 in ready:
            data = os.read(0, 65536)
            if data:
                sock.sendall(data)
            else:
                sock.shutdown(socket.SHUT_WR)
                inputs.remove(0)
        if sock.fileno() in ready:
            data = sock.recv(65536)
            if not data:
                return
            os.write(1, data)


def main(argv: list[str]) -> None:
    if argv[:1] == ["serve"]:
        serve()
    elif argv[:1] == ["wait"]:
        wait()
    elif len(argv) == CONNECT_ARGS and argv[0] == "connect":
        connect(argv[1], argv[2])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
