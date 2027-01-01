#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""agbox's outbound proxy, installed in the sandbox image as /usr/local/bin/agbox-proxy.

In a strict sandbox it is the only process that may connect to the internet
(the firewall lets only its user out), and it connects only to the domains on
the list mounted read-only at /run/agbox/outbound/domains. That list is
re-read whenever it changes, so `agbox allow` on the host applies at once.

HTTPS is not decrypted, but for the hosts of security.api_tokens and
security.inject and, for some agents, the agent's API (below): the proxy sees
the domain a connection is for, not what is sent; it checks that the TLS
handshake names that same domain, so a connection to an allowed server can't
ask it for another site it hosts.
Listed domains are reachable on the usual ports (443, 80 and 22, for ssh)
only; a line `example.com:8443` adds another port. The sandbox's own
services are reachable on any port. Standard library only; it runs on whatever
Python the image has.

It also answers the sandbox's DNS lookups (the firewall sends every other
user's DNS traffic to it): only names of one label, the sandbox's services
and containers (`mysql`), and with `security.host_ports`
`host.docker.internal` (whose ports the firewall opens to the agent itself,
not through the proxy, which refuses this machine always). A
lookup of any other name could carry data to whoever runs that name's DNS
server, without a connection ever being made; the proxy resolves the domains
it connects to itself.

It also listens on a port of its own for the agent's API calls, in plain
HTTP: it sends each one on to the agent's API host, for its paths only, over
HTTPS with the agent's token, which only the proxy's user can read, in the
header of the token's kind (AGBOX_CREDENTIAL_HEADER: `Authorization: Bearer`
or `x-api-key`), in place of the placeholder the agent holds; any other
credential header the agent sends is dropped.

An agent that takes no other address than its API's own (Codex;
AGBOX_CREDENTIAL_OPENED) goes through the proxy as any program does, and its
HTTPS connections to that host end here, as those of security.api_tokens' do
(below): only the calls listed go on, each with the login agbox renews on
the user's machine (see OpenedHandler). With `outbound: open` the proxy then
passes every other connection on as it is.

With remote MCP servers given a token (`auth:` on an agent.mcp entry) it
listens on another port for their calls, in plain HTTP as /HOST/PATH: it sends
each on to https://HOST/PATH with that host's token, for the methods given
only. With security.mcp_log it takes the calls of every remote MCP server it
can stand in for, with a token or not, as /NAME/PATH, and logs them (see
sandbox_mcplog.py).

The HTTPS connections to the hosts of security.api_tokens (AGBOX_TOOL_HOSTS)
end here, with a certificate made at the start that only this sandbox trusts:
each request goes on over HTTPS of the proxy's own with that host's token (see
ToolHandler), so that a tool such as gh needs none. Those to the hosts of
security.inject (AGBOX_INJECT_HOSTS) end here likewise: a secret goes into the
headers, form or JSON fields and query parameters its rules name, where the
client sent its placeholder (see InjectHandler and sandbox_inject.py). So do
those to the hosts of security.limits, which only the methods it gives reach.

In a strict sandbox it logs every connection it makes, on all of its ports:
where to and how many bytes each way, never what they were (see Egress).

  agbox-proxy serve               run the proxy (as its own user, from the entrypoint)
  agbox-proxy wait                return once the proxy accepts connections
  agbox-proxy connect HOST PORT   tunnel stdin/stdout through it (ssh ProxyCommand)
  agbox-proxy credential          take the agent's renewed login on stdin (as the
                                  proxy's user, by agbox on the user's machine)
"""

from __future__ import annotations

import base64
import contextlib
import ipaddress
import json
import os
import re
import select
import socket
import socketserver
import ssl
import sys
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Union
from urllib.parse import unquote

try:
    from . import sandbox_imap as imap
    from . import sandbox_inject as inject
    from . import sandbox_mcplog as mcplog
except ImportError:  # in the sandbox: a script, with the modules beside it
    import agbox_imap as imap  # type: ignore[import-not-found,no-redef]
    import agbox_inject as inject  # type: ignore[import-not-found,no-redef]
    import agbox_mcplog as mcplog  # type: ignore[import-not-found,no-redef]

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
HTTPS_PORT = 443
# The ports a listed domain is reachable on without a port of its own.
USUAL_PORTS = frozenset((HTTPS_PORT, HTTP_PORT, 22))
# A TLS handshake record, and the handshake message that opens one.
TLS_HANDSHAKE = 0x16
TLS_CLIENT_HELLO = 0x01
TLS_SERVER_NAME = 0x0000
TLS_RECORD_HEADER = 5
# A handshake message's type and length.
TLS_MESSAGE_HEADER = 4
DNS_LISTEN = ("127.0.0.1", 3053)
# The agent's API calls (generate.CREDENTIAL_PORT), and the token for them,
# put there by the entrypoint for the proxy's user alone.
CREDENTIAL_LISTEN = ("127.0.0.1", 3129)
CREDENTIAL_FILE = "/run/agbox-proxy/credential"
# How the agent's secret is sent, by its kind's header (AGBOX_CREDENTIAL_HEADER,
# agents.HEADER_BEARER and agents.HEADER_API_KEY).
CREDENTIAL_HEADERS = {"bearer": "Authorization: Bearer ", "x-api-key": "x-api-key: "}
# What the agent may not send on itself: the proxy adds the one credential.
CREDENTIAL_FIELDS = ("authorization:", "x-api-key:", "proxy-authorization:")
CREDENTIAL_LIMIT = 256 * 1024
# The cookies that belong to the servers' own infrastructure, not to an
# account (as Codex's http-client keeps them): they pass where others don't.
INFRASTRUCTURE_COOKIES = (
    "__cf_bm",
    "__cflb",
    "__cfruid",
    "__cfseq",
    "__cfwaitingroom",
    "__oailb",
    "_cfuvid",
    "cf_clearance",
    "cf_ob_info",
    "cf_use_ob",
)
# The folder's remotes with a stored token (gitrepos.GIT_PORT): their git
# requests, and each repository's token ("user:token") in GIT_TOKENS/<n>.
GIT_LISTEN = ("127.0.0.1", 3130)
GIT_TOKENS = "/run/agbox-proxy/git"
# The hosts remote MCP servers' `auth:` gives a token (config.API_PORT,
# AGBOX_API_HOSTS: "host:send:METHOD,METHOD …"), and each one's token
# ("user:token") in API_TOKENS/<n>.
API_LISTEN = ("127.0.0.1", 3131)
API_TOKENS = "/run/agbox-proxy/api"
# security.mcp_log (AGBOX_MCP_LOG: short or full): the servers logged and what
# to mask (mcplog.setup), and the log, opened by the entrypoint as root.
MCP_LOG_SETUP = "/run/agbox-proxy/mcp-log.json"
MCP_LOG_DESCRIPTOR = 3
# Strict outbound: the log of the connections made, opened by the entrypoint
# as root, and how often the counts of those still open are written.
EGRESS_LOG_DESCRIPTOR = 4
EGRESS_INTERVAL = 5
# security.api_tokens: what to add to which requests (generate.tools_setup), and
# the certificate for the hosts whose connections end in the proxy, all put
# there by the entrypoint.
TOOLS_SETUP = "/run/agbox-proxy/tools/tools.json"
TOOLS_CERTIFICATE = "/run/agbox-proxy/tools/server.crt"
TOOLS_KEY = "/run/agbox-proxy/tools/server.key"
# security.inject: its rules and secrets (generate.inject_setup), likewise.
INJECT_SETUP = "/run/agbox-proxy/tools/inject.json"
RESOLV_CONF = "/etc/resolv.conf"
DNS_HEADER = 12
DNS_TIMEOUT = 5
MAX_LABEL = 63
# A service or container name: one label.
SERVICE_NAME = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
HOST_NAMES = ("host.docker.internal", "gateway.docker.internal")


class Rules:
    """The allowed and denied domains, reloaded when the list file changes.

    A line `example.com` allows it and its subdomains on the usual ports;
    `example.com:8443` on that port too; `-gist.example.com` denies that name
    and its subdomains (on every port, or with `:port` on that one) even when a
    parent is allowed. Hosts that resolve into the sandbox's own networks (its
    services) are allowed on any port.
    """

    def __init__(
        self,
        path: str,
        local_nets: Iterable[str] = (),
        blocked: Iterable[str] = (),
        everything: bool = False,
    ) -> None:
        self.path = path
        # `outbound: open`: any host but this machine; the firewall refuses it
        # too, and the local network.
        self.everything = everything
        self.local = [ipaddress.ip_network(n, strict=False) for n in local_nets]
        # The host and the networks' gateways: never, even in a local network.
        self.blocked = {ipaddress.ip_address(ip) for ip in blocked}
        self.stamp: tuple[int, int, int] | None = None
        # (domain, port); port 0: the usual ports (allowed) or every port (denied).
        self.allowed: frozenset[tuple[str, int]] = frozenset()
        self.denied: frozenset[tuple[str, int]] = frozenset()
        self.lock = threading.Lock()

    def reload(self) -> None:
        try:
            info = Path(self.path).stat()
            stamp = (info.st_ino, info.st_mtime_ns, info.st_size)
        except OSError:
            stamp = None
        if stamp == self.stamp:
            return
        allowed: set[tuple[str, int]] = set()
        denied: set[tuple[str, int]] = set()
        if stamp is not None:
            try:
                lines = Path(self.path).read_text(encoding="utf-8").splitlines()
            except OSError:
                return  # keep the last good list
            for line in lines:
                line = line.strip().lower().rstrip(".")
                if not line or line.startswith("#"):
                    continue
                entry = _entry(line.lstrip("-"))
                if entry is not None:
                    (denied if line.startswith("-") else allowed).add(entry)
        with self.lock:
            self.allowed, self.denied, self.stamp = (
                frozenset(allowed),
                frozenset(denied),
                stamp,
            )

    def address(self, host: str, port: int = HTTPS_PORT) -> str | None:
        """Where to connect for `host` on `port`, or None when it is not allowed."""
        host = host.lower().rstrip(".")
        if not host:
            return None
        if self.everything:
            return None if self.this_machine(host) else host
        self.reload()
        if any(p in (0, port) and _matches(host, (d,)) for d, p in self.denied):
            return None
        if any(
            (p == port or (p == 0 and port in USUAL_PORTS)) and _matches(host, (d,))
            for d, p in self.allowed
        ):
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

    def this_machine(self, host: str) -> bool:
        """Whether `host` is, or resolves to, the user's machine or a gateway."""
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            return False  # connecting says why
        found = (ipaddress.ip_address(info[4][0]) for info in infos)
        return any(
            (getattr(ip, "ipv4_mapped", None) or ip) in self.blocked for ip in found
        )


def _entry(line: str) -> tuple[str, int] | None:
    """`example.com` or `example.com:8443` from the list, as (domain, port)."""
    domain, sep, port = line.partition(":")
    if not sep:
        return domain, 0
    if not port.isdigit() or not 0 < int(port) <= MAX_PORT:
        return None  # an IPv6 address or a typo: not a rule
    return domain, int(port)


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


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Egress:
    """The log of the connections the proxy makes: where to, through which of
    its ports, and the bytes sent and received; never a path, a header or
    what was sent.

    A connection gets a line when it opens, one every EGRESS_INTERVAL while
    its counts change, and one when it closes, each with its totals so far
    under the same `id`: one held open until the sandbox is killed is logged
    too, but for its last seconds."""

    def __init__(self, log: mcplog.LogFile) -> None:
        self.log = log
        self.lock = threading.Lock()
        self.last_id = 0
        self.open: dict[int, Counted] = {}

    def opened(
        self, upstream: socket.socket, host: str, port: int, via: str
    ) -> Counted:
        with self.lock:
            self.last_id += 1
            connection = Counted(self, upstream, self.last_id, host, port, via)
            self.open[connection.id] = connection
            self.log.write([connection.entry("open")])
        return connection

    def closed(self, connection: Counted) -> None:
        with self.lock:
            if self.open.pop(connection.id, None) is not None:
                self.log.write([connection.entry("closed")])

    def update(self) -> None:
        """Write the counts that changed since they were last written."""
        with self.lock:
            self.log.write([c.entry("open") for c in self.open.values() if c.changed()])

    def keep_updating(self) -> None:
        while True:
            time.sleep(EGRESS_INTERVAL)
            self.update()


class Counted:
    """A connection to a server, counting what passes. Bytes are counted
    before they are sent, so none leaves uncounted."""

    def __init__(
        self,
        egress: Egress,
        sock: socket.socket,
        number: int,
        host: str,
        port: int,
        via: str,
    ) -> None:
        self.egress = egress
        self.sock = sock
        self.id = number
        self.host = host
        self.port = port
        self.via = via
        self.sent = 0
        self.received = 0
        self.written = (0, 0)

    def entry(self, state: str) -> dict:
        self.written = (self.sent, self.received)
        return {
            "time": _now(),
            "id": self.id,
            "host": self.host,
            "port": self.port,
            "via": self.via,
            "sent": self.written[0],
            "received": self.written[1],
            "state": state,
        }

    def changed(self) -> bool:
        return self.written != (self.sent, self.received)

    def sendall(self, data: bytes) -> None:
        self.sent += len(data)
        self.sock.sendall(data)

    def recv(self, size: int) -> bytes:
        data = self.sock.recv(size)
        self.received += len(data)
        return data

    def settimeout(self, seconds: float | None) -> None:
        self.sock.settimeout(seconds)

    def fileno(self) -> int:
        return self.sock.fileno()

    def close(self) -> None:
        self.sock.close()
        self.egress.closed(self)


# A connection to a server, counted or (outbound: open) not.
Upstream = Union[socket.socket, Counted]


class Handler(socketserver.BaseRequestHandler):
    rules: Rules  # set by serve()
    egress = None  # type: Egress | None  # set by serve(), for every port
    log_lock = threading.Lock()

    def counted(
        self, upstream: socket.socket, host: str, port: int, via: str
    ) -> Upstream:
        if self.egress is None:
            return upstream
        return self.egress.opened(upstream, host.lower().rstrip("."), port, via)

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

        address = self.rules.address(host, port)
        if address is None and self.rules.everything:
            self.reply(
                403,
                f"{host} is your machine, never reached through agbox's proxy; "
                "security.host_ports opens ports of it, at host.docker.internal",
            )
            return
        if address is None:
            # Off the usual ports, allowing the bare domain would not help.
            if port in USUAL_PORTS:
                self.log_blocked(host)
                self.reply(
                    403,
                    f"{host} is not on this sandbox's outbound list. "
                    f"On your machine: agbox allow {host}",
                )
            else:
                self.log_blocked(f"{host}:{port}")
                self.reply(
                    403,
                    f"port {port} of {host} is not on this sandbox's outbound "
                    f"list. On your machine: agbox allow {host}:{port}",
                )
            return
        name = host.lower().rstrip(".")
        if tunnel and port == imap.PORT and name in MailHandler.boxes:
            self.with_token(name, MailHandler, rest, MailHandler.boxes[name])
            return
        limit = limit_over(name)
        if limit is not None:
            status, problem = 403, ""
            limited = InjectHandler.sites.get(name)
            if limited is None or limited.limit is None:
                problem = f"{name} is below a limited host, without a limit of its own"
            elif tunnel and port != HTTPS_PORT:
                problem = f"only port {HTTPS_PORT} of {name}, which is limited"
            elif not tunnel:
                # A lenient server could read a second request, or another
                # method, out of a head or length that isn't plain HTTP/1.x.
                problem = _malformed_head(lines)
                if not re.fullmatch("[0-9]{1,18}", fields.get("content-length", "0")):
                    problem = "bad Content-Length"
                status = 400
                if not problem and not limit.passes(method, path.partition("?")[0]):
                    status, problem = 405, limit_refusal(limit, name, method)
            if problem:
                self.log_blocked(f"{name}:{port} ({method}, security.limits)")
                self.reply(status, "security.limits: " + problem)
                return
        if tunnel and port == HTTPS_PORT:
            tool = ToolHandler.tools.get(name)
            if tool is not None:
                self.with_token(name, ToolHandler, rest, tool)
                return
            site = InjectHandler.sites.get(name)
            if site is not None:
                self.with_token(name, InjectHandler, rest, site)
                return
            if name == OpenedHandler.host:
                self.with_token(name, OpenedHandler, rest)
                return
        try:
            made = socket.create_connection((address, port), timeout=15)
        except OSError as error:
            self.reply(502, f"could not connect to {host}:{port} ({error})")
            return
        upstream = self.counted(made, host, port, "tunnel" if tunnel else "http")
        client.settimeout(None)
        upstream.settimeout(None)
        try:
            if tunnel:
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if port == HTTPS_PORT and not self.rules.everything:
                    started = self.checked_hello(host, rest)
                    if started is None:
                        client.close()
                        upstream.close()
                        return
                    rest = started
                if rest:
                    upstream.sendall(rest)
            else:
                dropped = HOP_HEADERS if limit is None else HOP_HEADERS + STEERING
                headers = [h for h in lines[1:] if not h.lower().startswith(dropped)]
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

    def checked_hello(self, host: str, rest: bytes) -> bytes | None:
        """What the client sends first in its tunnel to `host`, its TLS
        handshake; None when that names another site, which the server would
        serve instead of the one checked."""
        client = self.request
        client.settimeout(30)
        rest = client_hello(client, rest)
        client.settimeout(None)
        named = tls_server_name(rest)
        if named == host.lower().rstrip("."):
            return rest
        self.log_blocked(f"{host} (TLS for {named or 'no name'})")
        return None

    def with_token(
        self,
        host: str,
        handler: type[TokenHandler],
        rest: bytes,
        tool: Tool | Site | imap.Mailbox | None = None,
    ) -> None:
        """End the tunnel's TLS here, for its request to get the host's token
        (`tool`: security.api_tokens' entry, or security.inject's rules or
        mailbox for the host; None: the agent's API)."""
        client = self.request
        with contextlib.suppress(OSError):
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            hello = self.checked_hello(host, rest)
            if hello is None:
                return
            client.settimeout(30)
            opened = OpenedTls(client, handler.certificate, hello, tool)
            try:
                # Handles the request as it is made; `opened` stands for a socket.
                handler(
                    opened,  # type: ignore[arg-type]
                    self.client_address,
                    self.server,
                )
            finally:
                opened.close()

    def reply(self, status: int, message: str) -> None:
        reason = {
            400: "Bad Request",
            403: "Forbidden",
            405: "Method Not Allowed",
            426: "Upgrade Required",
            502: "Bad Gateway",
        }[status]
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


def client_hello(client: socket.socket, start: bytes) -> bytes:
    """What the client sends first, read until its TLS ClientHello is whole
    (it may span records). Returns what was read; anything that isn't a TLS
    handshake is returned as soon as that is clear."""
    data = start
    while len(data) <= HEAD_LIMIT:
        needed = _hello_length(data)
        if needed is None or len(data) >= needed:
            break
        chunk = client.recv(65536)
        if not chunk:
            break
        data += chunk
    return data


def _handshake(data: bytes) -> tuple[bytes, int] | None:
    """The handshake bytes in the TLS records `data` starts with, and where the
    last whole record ends; None when `data` does not start with one."""
    body = b""
    offset = 0
    while len(data) >= offset + TLS_RECORD_HEADER:
        if data[offset] != TLS_HANDSHAKE:
            return None if offset == 0 else (body, offset)
        length = int.from_bytes(data[offset + 3 : offset + 5], "big")
        if len(data) < offset + TLS_RECORD_HEADER + length:
            break
        body += data[offset + TLS_RECORD_HEADER : offset + TLS_RECORD_HEADER + length]
        offset += TLS_RECORD_HEADER + length
    if data[:1] and data[0] != TLS_HANDSHAKE:
        return None
    return body, offset


def _hello_length(data: bytes) -> int | None:
    """How many bytes `data` must hold for the ClientHello to be whole, as far
    as it tells (more may be asked for again); None when it is not one."""
    found = _handshake(data)
    if found is None:
        return None
    body, offset = found
    if len(body) >= TLS_MESSAGE_HEADER:
        if body[0] != TLS_CLIENT_HELLO:
            return None
        if len(body) >= TLS_MESSAGE_HEADER + int.from_bytes(body[1:4], "big"):
            return offset
    # The next record: its header, then its body once the header is in.
    if len(data) < offset + TLS_RECORD_HEADER:
        return offset + TLS_RECORD_HEADER
    return (
        offset
        + TLS_RECORD_HEADER
        + int.from_bytes(data[offset + 3 : offset + 5], "big")
    )


def tls_server_name(data: bytes) -> str | None:
    """The host name a TLS ClientHello asks for (its SNI), lower case without
    a trailing dot; None when `data` is not one or names no host."""
    found = _handshake(data)
    if found is None:
        return None
    body = found[0]
    try:
        if body[0] != TLS_CLIENT_HELLO:
            return None
        end = TLS_MESSAGE_HEADER + int.from_bytes(body[1:4], "big")
        at = TLS_MESSAGE_HEADER + 2 + 32  # version, random
        at += 1 + body[at]  # session id
        at += 2 + int.from_bytes(body[at : at + 2], "big")  # cipher suites
        at += 1 + body[at]  # compression methods
        extensions_end = at + 2 + int.from_bytes(body[at : at + 2], "big")
        at += 2
        if extensions_end > end or end > len(body):
            return None
        while at + 4 <= extensions_end:
            kind = int.from_bytes(body[at : at + 2], "big")
            size = int.from_bytes(body[at + 2 : at + 4], "big")
            at += 4
            if kind == TLS_SERVER_NAME:
                names_end = at + 2 + int.from_bytes(body[at : at + 2], "big")
                at += 2
                while at + 3 <= names_end:
                    name_type = body[at]
                    name_length = int.from_bytes(body[at + 1 : at + 3], "big")
                    at += 3
                    if name_type == 0:
                        name = body[at : at + name_length].decode("ascii")
                        return name.lower().rstrip(".") or None
                    at += name_length
                return None
            at += size
    except (IndexError, UnicodeDecodeError):
        return None
    return None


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
    client: socket.socket,
    upstream: Upstream,
    start: bytes,
    length: int,
    tap: mcplog.Tap | None = None,
) -> None:
    """Send exactly `length` bytes of request body; what follows (another
    request on the same connection) is not sent. `tap` gets a copy."""
    data = start[:length]
    if tap is not None:
        tap(data)
    upstream.sendall(data)
    left = length - len(data)
    while left > 0:
        chunk = client.recv(min(left, 65536))
        if not chunk:
            raise OSError("client closed during the request body")
        if tap is not None:
            tap(chunk)
        upstream.sendall(chunk)
        left -= len(chunk)


def relay_response(
    upstream: Upstream,
    client: socket.socket,
    call: mcplog.Call | None = None,
    dropped: tuple[bytes, ...] = (),
    passed: tuple[bytes, ...] = (),
    added: tuple[bytes, ...] = (),
    masker: inject.Masker | None = None,
) -> None:
    """Pass the response on, saying the connection closes after it, then close
    both: the client cannot send a second, unchecked request. `call`: what
    logs it; `dropped`: headers not passed on (lower case, with their colon),
    but for those starting with one of `passed`; `added`: header lines of the
    proxy's own; `masker`: stars out the secrets in it."""
    try:
        head = b""
        while True:
            while b"\r\n\r\n" not in head:
                chunk = upstream.recv(65536)
                if not chunk:
                    if masker is None:
                        client.sendall(head)
                    return
                head += chunk
                if len(head) > HEAD_LIMIT:
                    return
            header, rest = head.split(b"\r\n\r\n", 1)
            lines = header.split(b"\r\n")
            if masker is None or not re.match(rb"HTTP/1\.[01] 1\d\d\b", lines[0]):
                break
            head = rest  # an interim answer: the one to mask comes after it
        if call is not None:
            call.head(lines)
            call.response(rest)
        kept = [lines[0]] + [
            line
            for line in lines[1:]
            if not line.lower().startswith((b"connection:", b"keep-alive:", *dropped))
            or line.lower().startswith(passed)
        ]
        kept += [*added, b"Connection: close"]
        start = b"\r\n".join(kept) + b"\r\n\r\n"
        if masker is not None:
            client.sendall(masker.feed(start) + masker.end())
            upstream.settimeout(IDLE_LIMIT)
            relay_masked(upstream, client, masker, rest, _is_chunked(lines))
            return
        client.sendall(start + rest)
        upstream.settimeout(IDLE_LIMIT)
        while True:
            chunk = upstream.recv(65536)
            if not chunk:
                return
            if call is not None:
                call.response(chunk)
            client.sendall(chunk)
    except OSError:
        pass
    finally:
        client.close()
        upstream.close()


def _is_chunked(lines: list[bytes]) -> bool:
    return any(
        line.lower().startswith(b"transfer-encoding:") and b"chunked" in line.lower()
        for line in lines
    )


def relay_masked(
    upstream: Upstream,
    client: socket.socket,
    masker: inject.Masker,
    data: bytes,
    chunked: bool,
) -> None:
    """Pass an answer's body on (`data`: its start), its secrets starred out.
    A chunked one is taken out of its chunks for it, which could split a
    secret, and sent in others."""
    chunks = inject.Chunks() if chunked else None
    while True:
        if chunks is not None:
            try:
                data = chunks.feed(data)
            except ValueError:
                return  # cut short, as the client can tell
        done = chunks is not None and chunks.done
        data = masker.feed(data)
        if done:
            data += masker.end()
        if chunks is not None and data:
            data = b"%x\r\n%s\r\n" % (len(data), data)
        client.sendall(data + (b"0\r\n\r\n" if done else b""))
        if done:
            return
        data = upstream.recv(65536)
        if not data:
            if chunks is None:
                client.sendall(masker.end())
            return


def splice(a: socket.socket, b: Upstream) -> None:
    both: list[Upstream] = [a, b]
    try:
        while True:
            ready, _, _ = select.select(both, [], [], IDLE_LIMIT)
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


def dns_allowed(name: str, host_names: bool) -> bool:
    """Whether a lookup is answered: a service's name, and with
    `host_names` (security.host_ports) this machine's."""
    if SERVICE_NAME.match(name):
        return True
    return host_names and name in HOST_NAMES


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

    def __init__(self, upstream: str, host_names: bool, port: int = 53) -> None:
        self.upstream = (upstream, port)
        self.host_names = host_names

    def answer(self, message: bytes, tcp: bool) -> bytes | None:
        question = dns_question(message)
        if question is None:
            return None
        name, end = question
        if not dns_allowed(name, self.host_names):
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


class TokenHandler(Handler):
    """One HTTP request from the sandbox, sent on over TLS with a token
    added; what may go through, and with which token, is the subclass's
    `route`."""

    # Strict outbound: the outbound list still decides whether a host is
    # reachable (a denied one stays denied).
    strict = False
    port_name = "agbox's credential port"
    via = "agent API"  # as the egress log names the port
    port = HTTPS_PORT  # of the hosts it sends to
    # What may go through at all; `route` may narrow it. Never TRACE, which
    # would echo the token back, nor CONNECT or OPTIONS.
    methods = ("GET", "POST")  # type: tuple[str, ...]

    # Headers of the client's that go when a credential is added, and of the
    # server's answer that never reach it (lower case, with their colon).
    replaced = CREDENTIAL_FIELDS  # type: tuple[str, ...]
    withheld = ()  # type: tuple[bytes, ...]
    passed = ()  # type: tuple[bytes, ...]  # though `withheld` holds them
    # Header lines the proxy adds to the answer, and what masks it.
    added = ()  # type: tuple[bytes, ...]
    masker = None  # type: inject.Masker | None
    # Headers of the client's that go, credential or not.
    removed = ()  # type: tuple[str, ...]
    # For the hosts whose connections end here; set by serve().
    certificate: ssl.SSLContext

    def route(self, method: str, path: str) -> tuple[str, str | None] | None:
        """(host, the credential's header line) for this request, or None
        after replying with the refusal. No credential (a logged MCP server
        without `auth:`): the client's own headers go as they are."""
        raise NotImplementedError

    def refused(self, fields: dict[str, str]) -> bool:
        """Whether the request's headers are refused, after replying so."""
        return False

    def kept(self, fields: dict[str, str]) -> list[str]:
        """Header lines made of the client's that `replaced` took out."""
        return []

    def logged(self, method: str, path: str) -> mcplog.Call | None:
        """What logs this request, once routed; None: nothing does."""
        return None

    def changed(
        self,
        method: str,
        target: str,
        fields: dict[str, str],
        rest: bytes,
        length: int | None,
    ) -> tuple[str, bytes | None]:
        """The request's target and body as they go on, once routed (`rest`:
        the body's start; `length` None: it is chunked). No body: it is passed
        on as it comes. OSError or ValueError: the body can't be read."""
        return target, None

    def handle(self) -> None:
        client = self.request
        client.settimeout(30)
        try:
            read = read_head(client)
        except OSError:
            return
        if read is None:
            self.reply(400, "request head too large or cut short")
            return
        lines, rest = read
        malformed = _malformed_head(lines)
        if malformed:
            self.reply(400, malformed)
            return
        method, target, version = lines[0].split(" ")
        # Only what the clients use (`methods`), and no dot segments, which
        # could lead off the allowed paths.
        if method not in self.methods:
            self.reply(
                405, f"only {', '.join(self.methods)} go through {self.port_name}"
            )
            return
        path = target.split("?", 1)[0]
        segments = path.lower().replace("%2e", ".").split("/")
        if "." in segments or ".." in segments:
            self.reply(403, "no dot segments or escapes through " + self.port_name)
            return
        fields = _fields(lines[1:])
        if self.refused(fields):
            return
        routed = self.route(method, path)
        if routed is None:
            return
        host, credential = routed
        if self.strict and self.rules.address(host) is None:
            self.log_blocked(host)
            self.reply(403, host + " is not on the outbound list")
            return
        if _repeated(lines[1:]) & {"content-length", "transfer-encoding"}:
            self.reply(400, "repeated Content-Length or Transfer-Encoding header")
            return
        chunked = fields.get("transfer-encoding", "").lower() == "chunked"
        if "transfer-encoding" in fields and not chunked:
            self.reply(400, "unsupported Transfer-Encoding")
            return
        if chunked and "content-length" in fields:
            self.reply(400, "both Content-Length and Transfer-Encoding")
            return
        content_length = fields.get("content-length", "0")
        if not re.fullmatch(r"[0-9]{1,18}", content_length):
            self.reply(400, "bad Content-Length")
            return
        length = int(content_length)
        try:
            target, body = self.changed(
                method, target, fields, rest, None if chunked else length
            )
        except (OSError, ValueError) as error:
            self.reply(400, f"the request's body could not be read ({error})")
            return
        call = self.logged(method, path)
        # Whatever credential the client sent goes: only the proxy's is sent.
        dropped: tuple[str, ...] = HOP_HEADERS + ("host:", "expect:") + self.removed
        if credential is not None:
            dropped += self.replaced
        if call is not None or self.masker is not None:
            dropped += ("accept-encoding:",)  # an answer the log can read
        if body is not None:
            dropped += ("content-length:", "transfer-encoding:", "trailer:")
        headers = [h for h in lines[1:] if not h.lower().startswith(dropped)]
        headers += ["Host: " + host, "Connection: close"]
        if self.masker is not None:
            headers.append("Accept-Encoding: identity")
        if body is not None:
            rest, length, chunked = body, len(body), False
            headers.append(f"Content-Length: {length}")
        if credential is not None:
            headers += [*self.kept(fields), *credential.split("\r\n")]
        request_line = f"{method} {self.upstream_target(target)} {version}"
        head = "".join(h + "\r\n" for h in [request_line, *headers]) + "\r\n"
        try:
            self.forward(host, head, rest, None if chunked else length, call)
        finally:
            if call is not None:
                call.finish()

    def forward(
        self,
        host: str,
        head: str,
        rest: bytes,
        length: int | None,
        call: mcplog.Call | None,
    ) -> None:
        """Send the checked request on (`length` None: a chunked body, `rest`
        its start) and pass the answer back."""
        client = self.request
        tap = None if call is None else call.request
        try:
            made = self.open_upstream(host)
        except (OSError, ssl.SSLError) as error:
            self.reply(502, f"could not connect to {host} ({error})")
            return
        upstream = self.counted(made, host, HTTPS_PORT, self.via)
        client.settimeout(None)
        try:
            upstream.sendall(head.encode("latin-1"))
            if length is None:
                forward_chunked(client, upstream, rest, tap)
            else:
                forward_body(client, upstream, rest, length, tap)
        except OSError:
            client.close()
            upstream.close()
            return
        relay_response(
            upstream,
            client,
            call,
            self.withheld,
            self.passed,
            self.added,
            self.masker,
        )

    def upstream_target(self, target: str) -> str:
        """The request target as sent on."""
        return target

    def open_upstream(self, host: str) -> socket.socket:
        """A TLS connection to `host`, its certificate checked."""
        raw = socket.create_connection((host, self.port), timeout=15)
        try:
            tls = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        except BaseException:
            raw.close()
            raise
        tls.settimeout(None)
        return tls


class CredentialHandler(TokenHandler):
    """One API call of the agent, sent on to its API host alone, for its
    paths alone, with the agent's secret in its kind's header."""

    token = ""  # set by serve()
    header = ""  # a value of CREDENTIAL_HEADERS
    host = ""
    paths = ()  # type: tuple[str, ...]

    def route(self, method: str, path: str) -> tuple[str, str] | None:
        if not any(path == p or path.startswith(p + "/") for p in self.paths):
            self.log_blocked(f"{self.host}{path} (credential port)")
            self.reply(
                403,
                "only {} of {} go through agbox's credential port".format(
                    ", ".join(self.paths), self.host
                ),
            )
            return None
        return self.host, self.header + self.token


# Git's smart HTTP requests: the refs (GET), then fetching or pushing (POST).
GIT_SERVICES = ("git-upload-pack", "git-receive-pack")


# A repository path's segments as git hosts name them.
GIT_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")


class GitHandler(TokenHandler):
    """One git request for a repository the folder's access gives a token,
    sent on with that token: /HOST/PATH[.git]/info/refs?service=… (GET),
    /HOST/PATH[.git]/git-upload-pack or …/git-receive-pack (POST). An entry is
    one repository, (host, path); the remotes git sends here, SSH ones
    included, are rewritten to it in the sandbox's git config."""

    port_name = "agbox's git port"
    via = "git"
    repos = ()  # type: tuple[tuple[str, str], ...]
    tokens = {}  # type: dict[tuple[str, str], str]  # entry -> "Basic …"

    def route(self, method: str, path: str) -> tuple[str, str] | None:
        host, _, rest = path.lstrip("/").partition("/")
        host = host.lower()
        service = "info/refs" if method == "GET" else rest.rsplit("/", 1)[-1]
        repo = ""
        if (method == "GET" or service in GIT_SERVICES) and rest.endswith(
            "/" + service
        ):
            repo = rest[: -len(service) - 1]
        if repo.endswith(".git"):
            repo = repo[: -len(".git")]
        segments = repo.split("/") if repo else []
        if len(segments) >= 2 and all(  # noqa: PLR2004
            GIT_SEGMENT.fullmatch(s) and s not in (".", "..") for s in segments
        ):
            # Compared as git hosts do, and as agbox does: case-insensitively,
            # without trailing .git.
            key = repo_key(repo)
            for entry in self.repos:
                entry_host, entry_path = entry
                if host == entry_host.lower() and key == repo_key(entry_path):
                    return host, "Authorization: " + self.tokens[entry]
        self.log_blocked(f"{host}/{rest} (git port)")
        self.reply(
            403,
            "agbox's git port: {}/{} is not a repository git.access gives a "
            "token ({}); on your machine, list its remote in agbox.yaml's "
            "git.access".format(
                host,
                repo or rest,
                ", ".join(h + "/" + p for h, p in self.repos) or "none",
            ),
        )
        return None

    def upstream_target(self, target: str) -> str:
        """/HOST/PATH… on the port is /PATH… on the host."""
        return "/" + target.lstrip("/").partition("/")[2]


class ApiHandler(TokenHandler):
    """One call to a host that gets a token: /HOST/PATH, sent on to
    https://HOST/PATH with that host's token, for its methods only. With a
    log, one call to an MCP server's own endpoint: /NAME/PATH, sent on to the
    server's host, with its token if `auth:` gives it one."""

    port_name = "agbox's API port"
    via = "MCP"
    methods = ("GET", "POST", "DELETE")  # MCP's HTTP calls (config.MCP_METHODS)
    # host -> (Authorization value, the methods it may use)
    apis = {}  # type: dict[str, tuple[str, tuple[str, ...]]]
    log = None  # type: mcplog.Log | None
    # With a log: server name -> (host, path, whether it gets the token).
    servers = {}  # type: dict[str, tuple[str, str, bool]]

    def route(self, method: str, path: str) -> tuple[str, str | None] | None:
        if self.log is not None:
            return self.route_logged(path)
        host = path.lstrip("/").partition("/")[0].lower()
        api = self.apis.get(host)
        if api is not None and method in api[1]:
            return host, "Authorization: " + api[0]
        self.log_blocked(f"{host} {method} (API port)")
        if api is None:
            self.reply(
                403,
                "agbox's API port: {} gets no token ({}); on your machine, give "
                "its MCP server `auth:` in agbox.local.yaml".format(
                    host, ", ".join(self.apis) or "none"
                ),
            )
        else:
            self.reply(
                405,
                "agbox's API port: only {} go to {}".format(", ".join(api[1]), host),
            )
        return None

    def route_logged(self, path: str) -> tuple[str, str | None] | None:
        """A named server's endpoint alone: a call that could name another
        would be logged as what it isn't, or not at all."""
        name, slash, rest = path[1:].partition("/")
        server = self.servers.get(name) if path[:1] == "/" and slash else None
        if server is not None and unquote("/" + rest) == unquote(server[1]):
            host, _, token = server
            return host, "Authorization: " + self.apis[host][0] if token else None
        self.log_blocked(f"{path[:200]} (API port)")
        self.reply(
            403,
            "agbox's API port: only the MCP servers of agent.mcp go through it "
            "({}), each at its own URL".format(", ".join(self.servers) or "none"),
        )
        return None

    def logged(self, method: str, path: str) -> mcplog.Call | None:
        if self.log is None:
            return None
        return self.log.call(path[1:].partition("/")[0], method)

    def upstream_target(self, target: str) -> str:
        """/HOST/PATH… (or /NAME/PATH…) on the port is /PATH… on the host."""
        return "/" + target.lstrip("/").partition("/")[2]


class Tool:
    """A host of security.api_tokens: the header its token goes in, whole, and
    the methods and paths that get it (no paths: all)."""

    def __init__(
        self, host: str, header: str, methods: Iterable[str], paths: Iterable[str]
    ) -> None:
        self.host = host
        self.header = header
        self.methods = tuple(methods)
        self.paths = tuple(unquote(path) for path in paths)


class OpenedTls:
    """The client's end of a tunnel whose TLS ends here, used as the socket it
    stands for. `start`: what was read of it already."""

    def __init__(
        self,
        sock: socket.socket,
        context: ssl.SSLContext,
        start: bytes,
        tool: Tool | Site | imap.Mailbox | None,
    ) -> None:
        self.tool = tool
        self.sock = sock
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.incoming.write(start)
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.closed = False
        while True:
            try:
                self.tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                self.flush()
                self.fill()
            except ssl.SSLError:
                self.flush()  # the alert that says why
                raise
        self.flush()

    def flush(self) -> None:
        data = self.outgoing.read()
        if data:
            self.sock.sendall(data)

    def fill(self) -> None:
        data = self.sock.recv(65536)
        if data:
            self.incoming.write(data)
        else:
            self.incoming.write_eof()

    def recv(self, size: int) -> bytes:
        while True:
            try:
                return self.tls.read(size)
            except ssl.SSLWantReadError:
                self.flush()
                self.fill()
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return b""

    def sendall(self, data: bytes) -> None:
        left = memoryview(data)
        while left:
            left = left[self.tls.write(left) :]
            self.flush()

    def settimeout(self, seconds: float | None) -> None:
        self.sock.settimeout(seconds)

    def close(self) -> None:
        """Say the answer is whole, then let the client close first: closing
        with something of its unread (the body of a refused request) could
        lose the answer on its way."""
        if self.closed:
            return
        self.closed = True
        with contextlib.suppress(OSError, ValueError):
            with contextlib.suppress(ssl.SSLError):
                self.tls.unwrap()
            self.flush()
            self.sock.shutdown(socket.SHUT_WR)
            self.sock.settimeout(1)
            left = LINGER_LIMIT
            while left > 0:
                data = self.sock.recv(65536)
                if not data:
                    break
                left -= len(data)
        self.sock.close()


# How much of an unwanted request is read before its connection is closed.
LINGER_LIMIT = 1024 * 1024
# What the client may not send with a token added: a credential of its own, or
# another method or path than the ones checked, which some servers take from
# these.
# Headers some servers take another address or method from.
STEERING = (
    "x-http-method:",
    "x-http-method-override:",
    "x-method-override:",
    "x-original-url:",
    "x-rewrite-url:",
)
TOOL_REPLACED = (
    *CREDENTIAL_FIELDS,
    "cookie:",
    "private-token:",
    "job-token:",
    *STEERING,
)
# Git's own requests over HTTP, by a path's segments: never with a tool's token,
# git's being git.access's to give.
GIT_REQUESTS = ("git-upload-pack", "git-receive-pack", "git-upload-archive")
GIT_INFO = ("refs", "lfs")


class ToolHandler(TokenHandler):
    """One request of a command-line tool to a host of security.api_tokens,
    sent on with that host's token: for its methods, below its paths, and
    never git's. Any other goes on as any request to an allowed host may,
    without the token."""

    port_name = "agbox's proxy with a token"
    via = "API token"
    methods = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
    # A session's cookie would be a credential of its own, usable elsewhere.
    withheld = (b"set-cookie:",)
    tools = {}  # type: dict[str, Tool]

    def route(self, method: str, path: str) -> tuple[str, str | None] | None:
        tool = self.request.tool
        if not path.startswith("/") or {".", ".."} & set(self.segments(path)):
            self.reply(403, "no other address, dot segments or escapes of them here")
            return None
        if not self.gets_token(tool, path):
            return tool.host, None
        if method not in tool.methods:
            self.reply(
                405,
                "security.api_tokens: only {} go to {}".format(
                    ", ".join(tool.methods), tool.host
                ),
            )
            return None
        # The header the token goes in is the proxy's alone.
        self.replaced = (
            *TOOL_REPLACED,
            tool.header.partition(":")[0].lower() + ":",
        )
        return tool.host, tool.header

    @staticmethod
    def segments(path: str) -> list[str]:
        """The path's segments as the most lenient server could read them:
        unescaped more than once, a backslash for a slash, and what follows
        `;`, `?` or `#` in one left out."""
        while path != unquote(path):
            path = unquote(path)
        return [re.split("[;?#]", s)[0] for s in re.split(r"[/\\]", path)]

    @classmethod
    def is_git(cls, path: str) -> bool:
        parts = [part.lower() for part in cls.segments(path) if part]
        return any(part in GIT_REQUESTS for part in parts) or any(
            first == "info" and second in GIT_INFO
            for first, second in zip(parts, parts[1:])
        )

    @classmethod
    def gets_token(cls, tool: Tool, path: str) -> bool:
        if cls.is_git(path):
            return False
        plain = unquote(path)
        return not tool.paths or any(
            plain == below or plain.startswith(below + "/") for below in tool.paths
        )


def limit_over(host: str) -> inject.Limit | None:
    """security.limits' entry for a host; for one without, the nearest limited
    host's above it, whatever other setting names the host."""
    while host:
        site = InjectHandler.sites.get(host)
        if site is not None and site.limit is not None:
            return site.limit
        host = host.partition(".")[2]
    return None


def limit_refusal(limit: inject.Limit, host: str, method: str) -> str:
    """Said so that a test doesn't take it for the site's own fault."""
    return (
        f"agbox refused this {method}, and {host} never got it: only "
        f"{', '.join(limit.methods) or 'its exceptions'} go there"
        + (", to the addresses its `paths` list" if limit.paths else "")
    )


class Site:
    """A host of security.inject or security.limits: its rules, every secret
    they use, and its limit."""

    def __init__(
        self,
        host: str,
        rules: Iterable[inject.Rule],
        secrets: Iterable[inject.Secret],
        limit: inject.Limit | None = None,
        creator: inject.Creator | None = None,
    ) -> None:
        self.limit = limit
        self.creator = creator
        self.host = host
        self.rules = tuple(rules)
        self.secrets = tuple(secrets)


class InjectHandler(TokenHandler):
    """One request to a host of security.inject. Its rules' headers are set at
    and below their addresses, as a tool's token is; its fields and query
    parameters are swapped at exactly their address, only where the client
    sent the placeholder. Any other request goes on as it is, its cookies
    too (a login is a session), and every answer of a host with a secret is
    masked. With security.limits, only what its limit passes gets there."""

    port_name = "agbox's proxy with security.inject or security.limits"
    via = "inject"
    # OPTIONS: what a browser asks before some requests; never with a header.
    methods = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
    sites = {}  # type: dict[str, Site]

    def route(self, method: str, path: str) -> tuple[str, str | None] | None:
        site = self.request.tool
        parts = ToolHandler.segments(path)
        if not path.startswith("/") or {".", ".."} & set(parts):
            self.reply(403, "no other address, dot segments or escapes of them here")
            return None
        if site.limit is not None:
            if not site.limit.passes(method, path):
                self.log_blocked(f"{site.host} ({method}, security.limits)")
                self.reply(
                    405,
                    "security.limits: " + limit_refusal(site.limit, site.host, method),
                )
                return None
            self.removed += STEERING
        if site.secrets or site.creator is not None:
            self.masker = self.masking(site)
            # A part of an answer could begin or end within a secret.
            self.removed += ("range:", "if-range:")
        lines = []
        for rule in site.rules:
            if method == "OPTIONS" or not rule.headers or not rule.is_over(path):
                continue
            if not rule.applies(method):
                self.reply(
                    405,
                    "security.inject: only {} go to {}{}".format(
                        ", ".join(rule.methods), site.host, rule.path
                    ),
                )
                return None
            if not ToolHandler.is_git(path):
                lines += [
                    f"{name}: {before}{secret.value()}"
                    for name, (before, secret) in rule.headers.items()
                ]
        if not lines:
            return site.host, None
        self.replaced = TOOL_REPLACED + tuple(
            line.partition(":")[0].lower() + ":" for line in lines
        )
        self.withheld = ToolHandler.withheld
        return site.host, "\r\n".join(lines)

    @staticmethod
    def masking(site: Site) -> inject.Masker:
        made = [] if site.creator is None else site.creator.secrets()
        return inject.Masker([*site.secrets, *made])

    def changed(
        self,
        method: str,
        target: str,
        fields: dict[str, str],
        rest: bytes,
        length: int | None,
    ) -> tuple[str, bytes | None]:
        path = target.partition("?")[0]
        query: dict[str, inject.Secret] = {}
        wanted: dict[str, inject.Field] = {}
        for rule in self.request.tool.rules:
            if rule.is_at(path) and rule.applies(method):
                query.update(rule.query)
                wanted.update(rule.fields)
        if method in ("GET", "HEAD", "OPTIONS"):
            wanted = {}
        swapped: list[str] = []
        if query:
            target, swapped = inject.swap_target(target, query)
        body = None
        # A larger or compressed one is no login: it goes on as it comes.
        if wanted and "content-encoding" not in fields:
            if length is None:
                body = read_chunked(self.request, rest, inject.BODY_LIMIT)
            elif length <= inject.BODY_LIMIT:
                body = _Reader(self.request, rest).exactly(length)
        if body is not None:
            body, found = inject.swap_body(fields.get("content-type", ""), body, wanted)
            swapped += found
        if query or wanted:
            # The secret is for this address alone.
            self.removed += STEERING
            # For whoever sets the rule up: how many, never what.
            self.added = (b"X-Agbox-Swapped: %d" % len(swapped),)
        creator = self.request.tool.creator
        if creator is not None and swapped:
            made = {secret.text for secret in creator.secrets()}
            created = sum(secret in made for secret in swapped)
            if created:
                # So that a slip in a stored secret's name shows.
                self.added += (b"X-Agbox-Created: %d" % created,)
                self.masker = self.masking(self.request.tool)
        return target, body


class MailHandler(TokenHandler):
    """A connection to a mailbox of security.inject (imaps://): see
    sandbox_imap.py."""

    port_name = "agbox's proxy with security.inject"
    via = "inject"
    port = imap.PORT
    boxes = {}  # type: dict[str, imap.Mailbox]

    def handle(self) -> None:
        box = self.request.tool
        try:
            made = self.open_upstream(box.host)
        except (OSError, ssl.SSLError) as error:
            with contextlib.suppress(OSError):
                text = f"* BYE agbox could not connect to {box.host} ({error})"
                self.request.sendall(
                    " ".join(text.split()).encode("ascii", "replace") + b"\r\n"
                )
            return
        server = self.counted(made, box.host, self.port, self.via)
        try:
            imap.Session(
                self.request,
                server,
                box,
                lambda what: self.log_blocked(f"{box.host}:{self.port} ({what})"),
            ).run()
        except OSError:
            pass  # either side is gone, or doesn't speak IMAP
        finally:
            server.close()


class Login:
    """The agent's login as agbox on the user's machine last gave it: the
    token, then header lines that go with it (the account it is for). Read
    again whenever the file is replaced: a session outlives a token."""

    def __init__(self, path: str, header: str) -> None:
        self.path = path
        self.header = header  # a value of CREDENTIAL_HEADERS
        self.stamp = None  # type: tuple[int, int, int] | None
        self.lines = ()  # type: tuple[str, ...]
        self.lock = threading.Lock()

    def read(self) -> tuple[str, ...]:
        """The header lines to add; none: there is no login."""
        with self.lock, contextlib.suppress(OSError):
            info = Path(self.path).stat()
            stamp = (info.st_ino, info.st_mtime_ns, info.st_size)
            if stamp != self.stamp:
                lines = Path(self.path).read_text(encoding="ascii").split("\n")
                lines = [line.strip() for line in lines if line.strip()]
                if lines:
                    self.lines = (self.header + lines[0], *lines[1:])
                    self.stamp = stamp
        return self.lines


class OpenedHandler(TokenHandler):
    """One call of the agent to its API's own address, whose connection ends
    here: sent on with the login when it is one of `calls`, else refused. The
    login may open more than that API (a whole ChatGPT account), so nothing
    else of the host is reachable through it, with the login or without."""

    port_name = "agbox's proxy with the agent's login"
    replaced: tuple[str, ...] = CREDENTIAL_FIELDS + (
        "cookie:",
        "x-http-method:",
        "x-http-method-override:",
        "x-method-override:",
        "x-original-url:",
        "x-rewrite-url:",
    )
    withheld = (b"set-cookie:",)
    passed = tuple(
        b"set-cookie: " + name.encode() + b"=" for name in INFRASTRUCTURE_COOKIES
    )
    host = ""  # set by serve(), with the next two
    login: Login
    calls = frozenset()  # type: frozenset[tuple[str, str]]  # (method, path)

    def route(self, method: str, path: str) -> tuple[str, str] | None:
        if (method, path) not in self.calls:
            self.log_blocked(f"{self.host}{path[:200]} ({method}, agent API)")
            self.reply(
                403,
                f"{method} {self.host}{path[:200]} is not among the calls the "
                "agent's login is added to",
            )
            return None
        lines = self.login.read()
        # What the login's own lines say is the proxy's alone.
        self.replaced = type(self).replaced + tuple(
            line.partition(":")[0].lower() + ":" for line in lines
        )
        return self.host, "\r\n".join(lines)

    def refused(self, fields: dict[str, str]) -> bool:
        """A WebSocket would carry any number of requests unseen: agents go on
        over plain HTTPS when told so."""
        if "upgrade" not in fields:
            return False
        self.reply(426, "no WebSocket here: use plain HTTPS requests")
        return True

    def kept(self, fields: dict[str, str]) -> list[str]:
        cookies = [
            cookie.strip()
            for cookie in fields.get("cookie", "").split(";")
            if cookie.partition("=")[0].strip() in INFRASTRUCTURE_COOKIES
        ]
        return ["Cookie: " + "; ".join(cookies)] if cookies else []


# A header name (RFC 9110 token), with nothing between it and its colon.
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
# Characters no request line or header line may hold: control characters
# but tab. A lone CR or LF would end a line for a lenient server, so a second
# request could follow, given the token the proxy adds after the lines.
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def _malformed_head(lines: list[str]) -> str:
    """Why a request head from the sandbox can't be sent on as it is; empty
    when it can. Only plain HTTP/1.x is let through: one space between the
    parts of the request line, valid header names, no control characters,
    no folded lines."""
    if any(_CONTROL.search(line) for line in lines):
        return "control characters in the request head"
    parts = lines[0].split(" ")
    if len(parts) != 3 or not all(parts) or "\t" in lines[0]:  # noqa: PLR2004
        return "not an HTTP request"
    if parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
        return "only HTTP/1.0 and HTTP/1.1"
    for line in lines[1:]:
        name, sep, _ = line.partition(":")
        if not sep or not _HEADER_NAME.fullmatch(name):
            return "bad header line"
    return ""


def read_head(sock: socket.socket) -> tuple[list[str], bytes] | None:
    """The request's head as lines, and what came after it; None when it is
    too large or the connection ends first."""
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(65536)
        if not chunk:
            return None
        head += chunk
        if len(head) > HEAD_LIMIT:
            return None
    header, rest = head.split(b"\r\n\r\n", 1)
    return header.decode("latin-1").split("\r\n"), rest


class _Reader:
    """Bytes from a socket, after some already read."""

    def __init__(self, sock: socket.socket, data: bytes) -> None:
        self.sock = sock
        self.data = data

    def line(self) -> bytes:
        while b"\r\n" not in self.data:
            if len(self.data) > HEAD_LIMIT:
                raise OSError("a line of the request body is too long")
            self._more()
        line, _, self.data = self.data.partition(b"\r\n")
        return line

    def exactly(self, size: int) -> bytes:
        while len(self.data) < size:
            self._more()
        data, self.data = self.data[:size], self.data[size:]
        return data

    def _more(self) -> None:
        chunk = self.sock.recv(65536)
        if not chunk:
            raise OSError("client closed during the request body")
        self.data += chunk


def forward_chunked(
    client: socket.socket,
    upstream: Upstream,
    start: bytes,
    tap: mcplog.Tap | None = None,
) -> None:
    """Send one chunked request body, up to its last chunk and trailers; what
    follows (another request) is not sent. `tap` gets a copy of the body."""
    reader = _Reader(client, start)
    while True:
        line = reader.line()
        # Sent on rewritten: hex digits only, no extensions, so the server
        # reads the size the proxy read.
        digits = line.split(b";", 1)[0]
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,15}", digits):
            raise OSError("bad chunk size")
        size = int(digits, 16)
        upstream.sendall(b"%x\r\n" % size)
        if size == 0:
            # Trailers are read and dropped; the body ends here.
            while reader.line():
                pass
            upstream.sendall(b"\r\n")
            return
        data = reader.exactly(size + 2)
        if data[-2:] != b"\r\n":
            raise OSError("a chunk does not end with CRLF")
        if tap is not None:
            tap(data[:-2])
        upstream.sendall(data)


def read_chunked(client: socket.socket, start: bytes, limit: int) -> bytes:
    """A chunked request body, whole; ValueError past `limit`."""
    reader, body = _Reader(client, start), b""
    while True:
        digits = reader.line().split(b";", 1)[0]
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,15}", digits):
            raise ValueError("bad chunk size")
        size = int(digits, 16)
        if size == 0:
            while reader.line():
                pass  # trailers are dropped
            return body
        if len(body) + size > limit:
            raise ValueError("too large")
        data = reader.exactly(size + 2)
        if data[-2:] != b"\r\n":
            raise ValueError("a chunk does not end with CRLF")
        body += data[:-2]


class DnsUdpServer(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve() -> None:
    host = os.environ.get("AGBOX_CREDENTIAL_HOST", "")
    opened = bool(host and os.environ.get("AGBOX_CREDENTIAL_OPENED"))
    Handler.rules = Rules(
        LIST_FILE,
        os.environ.get("AGBOX_LOCAL_NETS", "").split(),
        os.environ.get("AGBOX_BLOCKED_IPS", "").split(),
        # Only for an agent whose connections must come through here.
        everything=opened and os.environ.get("AGBOX_OUTBOUND") == "open",
    )
    if os.environ.get("AGBOX_OUTBOUND") == "strict":
        # On the class every port's handler shares.
        Handler.egress = egress_log()
        threading.Thread(target=Handler.egress.keep_updating, daemon=True).start()
    dns = Dns(upstream_dns(), bool(os.environ.get("AGBOX_HOST_PORTS", "").split()))
    DnsUdpHandler.dns = DnsTcpHandler.dns = dns
    servers: list[socketserver.BaseServer] = [
        DnsUdpServer(DNS_LISTEN, DnsUdpHandler),
        Server(DNS_LISTEN, DnsTcpHandler),
    ]
    if opened:
        OpenedHandler.host = host
        OpenedHandler.login, OpenedHandler.calls = opened_login()
        OpenedHandler.rules = Handler.rules
        OpenedHandler.strict = os.environ.get("AGBOX_OUTBOUND") == "strict"
    elif host:
        # Unreadable or empty: the proxy stops, and the sandbox doesn't start.
        CredentialHandler.token = Path(CREDENTIAL_FILE).read_text().strip()
        if not CredentialHandler.token:
            sys.exit("agbox: the agent's token is empty")
        header = os.environ.get("AGBOX_CREDENTIAL_HEADER", "")
        if header not in CREDENTIAL_HEADERS:
            sys.exit("agbox: the agent's token has no known kind")
        CredentialHandler.header = CREDENTIAL_HEADERS[header]
        CredentialHandler.host = host
        CredentialHandler.paths = tuple(
            os.environ.get("AGBOX_CREDENTIAL_PATHS", "").split()
        )
        CredentialHandler.rules = Handler.rules
        CredentialHandler.strict = os.environ.get("AGBOX_OUTBOUND") == "strict"
        servers.append(Server(CREDENTIAL_LISTEN, CredentialHandler))
    repos = git_repos()
    if repos:
        GitHandler.repos = tuple(repos)
        GitHandler.tokens = git_tokens(repos)
        GitHandler.rules = Handler.rules
        GitHandler.strict = os.environ.get("AGBOX_OUTBOUND") == "strict"
        servers.append(Server(GIT_LISTEN, GitHandler))
    apis = api_hosts()
    level = os.environ.get("AGBOX_MCP_LOG", "")
    if apis or level:
        ApiHandler.apis = api_tokens(apis)
        if level:
            ApiHandler.servers, ApiHandler.log = mcp_log(level, ApiHandler.apis)
        ApiHandler.rules = Handler.rules
        ApiHandler.strict = os.environ.get("AGBOX_OUTBOUND") == "strict"
        servers.append(Server(API_LISTEN, ApiHandler))
    hosts = os.environ.get("AGBOX_TOOL_HOSTS", "").split()
    if hosts:
        ToolHandler.tools = tools(hosts)
        ToolHandler.rules = Handler.rules
        ToolHandler.strict = os.environ.get("AGBOX_OUTBOUND") == "strict"
    injected = os.environ.get("AGBOX_INJECT_HOSTS", "").split()
    if injected:
        InjectHandler.sites = inject_sites(injected)
        MailHandler.boxes = mailboxes()
        InjectHandler.rules = Handler.rules
        InjectHandler.strict = os.environ.get("AGBOX_OUTBOUND") == "strict"
    if opened or hosts or injected:
        TokenHandler.certificate = tools_certificate()
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    with Server(LISTEN, Handler) as server:
        server.serve_forever()


def opened_login() -> tuple[Login, frozenset[tuple[str, str]]]:
    """The agent's login and the calls it is for (AGBOX_CREDENTIAL_PATHS:
    "METHOD:/path …"); either missing stops the proxy, and with it the
    sandbox."""
    header = CREDENTIAL_HEADERS.get(os.environ.get("AGBOX_CREDENTIAL_HEADER", ""))
    calls = [
        call.partition(":")[::2]
        for call in os.environ.get("AGBOX_CREDENTIAL_PATHS", "").split()
    ]
    if header is None or not calls or not all(m and p[:1] == "/" for m, p in calls):
        sys.exit("agbox: the agent's login has no known kind or calls")
    login = Login(CREDENTIAL_FILE, header)
    if not login.read():
        sys.exit("agbox: the agent's login is empty")
    return login, frozenset(calls)


def take_login() -> None:
    """`agbox-proxy credential`: put the login read on stdin in place of the
    one there, at once, for the proxy's user alone."""
    text = sys.stdin.read(CREDENTIAL_LIMIT + 1)
    if not text.strip() or len(text) > CREDENTIAL_LIMIT:
        sys.exit("agbox: no login on stdin")
    path = Path(CREDENTIAL_FILE)
    new = path.with_name(f"credential.{os.getpid()}")
    descriptor = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="ascii") as handle:
        handle.write(text)
    new.replace(path)


def egress_log() -> Egress:
    """The log on the file the entrypoint opened; without it the proxy stops,
    and with it the sandbox."""
    try:
        os.fstat(EGRESS_LOG_DESCRIPTOR)
    except OSError:
        sys.exit("agbox: the egress log could not be set up")
    return Egress(mcplog.LogFile(EGRESS_LOG_DESCRIPTOR))


def git_repos() -> list[tuple[str, str]]:
    """Each repository of AGBOX_GIT_REPOS ("host/path host/path …"):
    (host, path), numbered as the tokens are; any other entry stops the
    proxy, and with it the sandbox."""
    found = []
    for entry in os.environ.get("AGBOX_GIT_REPOS", "").split():
        host, _, path = entry.partition("/")
        if not host or not path:
            sys.exit(f"agbox: the git port's repository {entry} is not host/path")
        found.append((host, path))
    return found


def repo_key(path: str) -> str:
    """A repository path as compared: lower case, without trailing .git
    (gitrepos.repo_key)."""
    path = path.lower()
    while path.endswith(".git"):
        path = path[: -len(".git")]
    return path


def git_tokens(
    repos: Iterable[tuple[str, str]],
) -> dict[tuple[str, str], str]:
    """Each repository's Authorization value, from GIT_TOKENS/<n>, n counting
    the repositories from 1; a missing or empty token stops the proxy, and
    with it the sandbox."""
    tokens = {}
    for number, repo in enumerate(repos, 1):
        try:
            secret = Path(GIT_TOKENS, str(number)).read_text().strip()
        except OSError:
            secret = ""
        if ":" not in secret or secret.startswith(":") or secret.endswith(":"):
            sys.exit(f"agbox: the git token for {repo[0]}/{repo[1]} is missing")
        tokens[repo] = "Basic " + base64.b64encode(secret.encode()).decode()
    return tokens


def api_hosts() -> list[tuple[str, str, tuple[str, ...]]]:
    """Each entry of AGBOX_API_HOSTS ("host:send:METHOD,METHOD …"): (host,
    send, methods)."""
    found = []
    for entry in os.environ.get("AGBOX_API_HOSTS", "").split():
        host, _, rest = entry.partition(":")
        send, _, methods = rest.partition(":")
        found.append((host.lower(), send, tuple(m for m in methods.split(",") if m)))
    return found


def api_tokens(
    apis: Iterable[tuple[str, str, tuple[str, ...]]],
) -> dict[str, tuple[str, tuple[str, ...]]]:
    """Each API host's Authorization value and methods, its token from
    API_TOKENS/<n>, n counting the hosts from 1: "user:token" sent as Basic,
    or its token alone as Bearer. A missing or empty token, or anything
    unexpected, stops the proxy, and with it the sandbox."""
    found = {}
    for number, (host, send, methods) in enumerate(apis, 1):
        try:
            secret = Path(API_TOKENS, str(number)).read_text().strip()
        except OSError:
            secret = ""
        user, _, token = secret.partition(":")
        if not user or not token or send not in ("basic", "bearer") or not methods:
            sys.exit(f"agbox: the API token for {host} is missing")
        found[host] = (
            "Basic " + base64.b64encode(secret.encode()).decode()
            if send == "basic"
            else "Bearer " + token,
            methods,
        )
    return found


def tools(hosts: Iterable[str]) -> dict[str, Tool]:
    """AGBOX_TOOL_HOSTS' hosts, each with what TOOLS_SETUP says of it; one
    missing there stops the proxy, and with it the sandbox."""
    try:
        setup = json.loads(Path(TOOLS_SETUP).read_text(encoding="utf-8"))
        found = {
            host: Tool(
                host,
                str(setup[host]["header"]),
                [str(method) for method in setup[host]["methods"]],
                [str(path) for path in setup[host]["paths"]],
            )
            for host in hosts
        }
    except (OSError, ValueError, KeyError, TypeError):
        sys.exit("agbox: the tokens of security.api_tokens are missing")
    if not all(t.methods and t.header.partition(": ")[2] for t in found.values()):
        sys.exit("agbox: a token of security.api_tokens is empty")
    return found


def inject_sites(hosts: Iterable[str]) -> dict[str, Site]:
    """AGBOX_INJECT_HOSTS' hosts, each with INJECT_SETUP's rules for it;
    anything missing there stops the proxy, and with it the sandbox."""
    try:
        setup = json.loads(Path(INJECT_SETUP).read_text(encoding="utf-8"))
        secrets = {
            name: inject.Secret(given["placeholder"], given["value"], given["totp"])
            for name, given in setup["secrets"].items()
        }
        limits = {
            host: inject.Limit(
                given["methods"],
                [(method, path) for method, path in given["allowed"]],
                given["paths"],
            )
            for host, given in setup["limits"].items()
        }
        created = setup["created"]
        creator = created and inject.Creator(created["master"], created["taken"])
        found = {}
        for host in hosts:
            rules = [rule for rule in setup["rules"] if rule["host"] == host]
            if host in setup["mailboxes"] and not rules and host not in limits:
                continue
            used = {
                name
                for rule in rules
                for name in [
                    *(name for names in rule["fields"].values() for name in names),
                    *rule["query"].values(),
                    *(name for _, name in rule["headers"].values()),
                ]
            }
            creates = inject.CREATED in used
            used.discard(inject.CREATED)
            if creates and not creator:
                raise ValueError("no master secret")
            if not (used or creates or host in limits) or not all(
                secrets[name].text for name in used
            ):
                raise ValueError(host)
            found[host] = Site(
                host,
                [
                    inject.Rule(
                        rule["path"],
                        rule["methods"],
                        {
                            header: (before, secrets[name])
                            for header, (before, name) in rule["headers"].items()
                        },
                        {
                            field: inject.Field(
                                [
                                    secrets[name]
                                    for name in names
                                    if name != inject.CREATED
                                ],
                                creator if inject.CREATED in names else None,
                            )
                            for field, names in rule["fields"].items()
                        },
                        {q: secrets[name] for q, name in rule["query"].items()},
                    )
                    for rule in rules
                ],
                [secrets[name] for name in sorted(used)],
                limits.get(host),
                creator if creates else None,
            )
        if not set(limits) <= set(found):
            raise ValueError("a limit for no host")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, re.error):
        # Not the error itself: it could hold a secret.
        sys.exit(
            "agbox: the setup of security.inject and security.limits is missing or "
            "unreadable"
        )
    return found


def mailboxes() -> dict[str, imap.Mailbox]:
    """INJECT_SETUP's mailboxes; anything missing stops the proxy."""
    try:
        setup = json.loads(Path(INJECT_SETUP).read_text(encoding="utf-8"))
        found = {}
        for host, given in setup["mailboxes"].items():
            fields = {}
            for field, name in given["fields"].items():
                secret = setup["secrets"][name]
                fields[field] = inject.Secret(
                    secret["placeholder"], secret["value"], secret["totp"]
                )
                if not secret["value"]:
                    raise ValueError(host)
            found[host] = imap.Mailbox(host, fields, given["methods"], given["folders"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        sys.exit("agbox: the mailboxes of security.inject are missing or unreadable")
    return found


def tools_certificate() -> ssl.SSLContext:
    """TLS as the proxy speaks it for the hosts whose connections it ends."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(TOOLS_CERTIFICATE, TOOLS_KEY)
    except (OSError, ssl.SSLError):
        sys.exit("agbox: the proxy's certificate is missing")
    context.set_alpn_protocols(["http/1.1"])
    return context


def mcp_log(
    level: str, apis: dict[str, tuple[str, tuple[str, ...]]]
) -> tuple[dict[str, tuple[str, str, bool]], mcplog.Log]:
    """The servers to log and their log, from MCP_LOG_SETUP and the file the
    entrypoint opened; anything missing stops the proxy, and with it the
    sandbox: no call goes unlogged for it."""
    if level not in (mcplog.SHORT, mcplog.FULL):
        sys.exit("agbox: security.mcp_log is neither short nor full")
    try:
        os.fstat(MCP_LOG_DESCRIPTOR)
        setup = json.loads(Path(MCP_LOG_SETUP).read_text(encoding="utf-8"))
        servers = {
            str(name): (str(s["host"]), str(s["path"]), bool(s["token"]))
            for name, s in setup["servers"].items()
        }
        names, secrets = list(setup["mask"]), list(setup["secrets"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        sys.exit("agbox: the MCP log could not be set up")
    if any(token and host not in apis for host, _, token in servers.values()):
        sys.exit("agbox: the API token of a logged MCP server is missing")
    for authorization, _ in apis.values():
        scheme, _, sent = authorization.partition(" ")
        secrets.append(sent)
        if scheme == "Basic":
            pair = base64.b64decode(sent).decode("utf-8", "replace")
            secrets += [pair, pair.partition(":")[2]]
    scrubber = mcplog.Scrubber(names, secrets)
    return servers, mcplog.Log(MCP_LOG_DESCRIPTOR, level, scrubber)


def wait(seconds: float = 10) -> None:
    deadline = time.monotonic() + seconds
    while True:
        try:
            socket.create_connection(LISTEN, timeout=1).close()
            socket.create_connection(DNS_LISTEN, timeout=1).close()
            if os.environ.get("AGBOX_CREDENTIAL_HOST") and not os.environ.get(
                "AGBOX_CREDENTIAL_OPENED"
            ):
                socket.create_connection(CREDENTIAL_LISTEN, timeout=1).close()
            if git_repos():
                socket.create_connection(GIT_LISTEN, timeout=1).close()
            if api_hosts() or os.environ.get("AGBOX_MCP_LOG"):
                socket.create_connection(API_LISTEN, timeout=1).close()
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
    elif argv[:1] == ["credential"]:
        take_login()
    elif len(argv) == CONNECT_ARGS and argv[0] == "connect":
        connect(argv[1], argv[2])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
