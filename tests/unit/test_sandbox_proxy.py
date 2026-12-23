# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import ast
import contextlib
import socket
import ssl
import threading
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import sandbox_proxy


@pytest.fixture
def domains(tmp_path: Path) -> Path:
    path = tmp_path / "domains"
    path.write_text("# comment\ngithub.com\n-gist.github.com\nexample.org.\n")
    return path


@pytest.fixture
def rules(domains: Path) -> sandbox_proxy.Rules:
    return sandbox_proxy.Rules(str(domains), ["172.30.0.0/16"])


def test_domains_and_subdomains(rules: sandbox_proxy.Rules) -> None:
    assert rules.address("github.com") == "github.com"
    assert rules.address("API.GitHub.com.") == "api.github.com"
    assert rules.address("example.org") == "example.org"


@pytest.mark.parametrize(
    "host",
    ["notgithub.com", "github.com.evil.io", "gist.github.com", "x.gist.github.com", ""],
)
def test_other_and_denied_hosts_are_refused(
    rules: sandbox_proxy.Rules, host: str
) -> None:
    assert rules.address(host) is None


def test_changes_are_picked_up_and_a_missing_list_allows_nothing(
    rules: sandbox_proxy.Rules, domains: Path
) -> None:
    assert rules.address("laravel.com") is None
    replacement = domains.with_name(".tmp")
    replacement.write_text("laravel.com\n")
    replacement.replace(domains)
    assert rules.address("laravel.com") == "laravel.com"
    assert rules.address("github.com") is None
    domains.unlink()
    assert rules.address("laravel.com") is None


def test_hosts_in_the_sandbox_networks_go_to_the_checked_address(
    rules: sandbox_proxy.Rules,
) -> None:
    local = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.30.0.5", 0))]
    with mock.patch.object(socket, "getaddrinfo", return_value=local):
        assert rules.address("mysql") == "172.30.0.5"
    public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
    with mock.patch.object(socket, "getaddrinfo", return_value=public):
        assert rules.address("evil.io") is None


def test_an_unlisted_name_with_a_dot_is_never_looked_up(
    rules: sandbox_proxy.Rules,
) -> None:
    # Looking it up would carry it to its DNS server, even though the
    # connection is refused: data in the name would leave.
    local = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.30.0.5", 0))]
    with mock.patch.object(socket, "getaddrinfo", return_value=local) as lookup:
        assert rules.address("c2VjcmV0.attacker.example") is None
        assert rules.address("db.local") is None
        lookup.assert_not_called()
        assert rules.address("mysql") == "172.30.0.5"
        assert rules.address("172.30.0.5") == "172.30.0.5"
    assert lookup.call_count == 2  # mysql, 172.30.0.5


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a.com:8443", ("a.com", 8443)),
        ("a.com", ("a.com", 443)),
        ("[::1]:80", ("::1", 80)),
        ("a.com:x", ("a.com", -1)),
    ],
)
def test_split_host_port(text: str, expected: tuple[str, int]) -> None:
    assert sandbox_proxy.split_host_port(text, 443) == expected


def test_the_host_and_gateways_are_refused_even_in_a_sandbox_network(
    domains: Path,
) -> None:
    rules = sandbox_proxy.Rules(str(domains), ["172.30.0.0/16"], ["172.30.0.1"])
    gateway = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.30.0.1", 0))]
    with mock.patch.object(socket, "getaddrinfo", return_value=gateway):
        assert rules.address("172.30.0.1") is None
        assert rules.address("host.docker.internal") is None


class Upstream:
    """A web server on this machine that records the requests it gets and
    answers each with a keep-alive response."""

    def __init__(self) -> None:
        self.requests: list[bytes] = []
        self.hosts: list[str] = []  # where a handler connected, when it says
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            conn, _ = self.sock.accept()
            data = b""
            conn.settimeout(2)
            try:
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                    if data.endswith(b"\r\n\r\n") or b"\r\n\r\nbody" in data:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                            b"Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\nok"
                        )
            except OSError:
                pass
            self.requests.append(data)
            conn.close()


@pytest.fixture
def proxy(tmp_path: Path) -> Iterator[tuple[tuple[str, int], Upstream]]:
    listed = tmp_path / "domains"
    upstream = Upstream()
    listed.write_text(f"localhost:{upstream.port}\n")

    class Handler(sandbox_proxy.Handler):
        rules = sandbox_proxy.Rules(str(listed))

    with mock.patch.object(sandbox_proxy, "BLOCKED_LOG", str(tmp_path / "blocked")):
        server = sandbox_proxy.Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server.server_address[:2], upstream
        server.shutdown()
        server.server_close()


def exchange(address: tuple[str, int], request: bytes) -> bytes:
    with socket.create_connection(address, timeout=5) as sock:
        sock.sendall(request)
        response = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                return response
            response += chunk


def test_a_host_header_for_another_site_is_refused(
    proxy: tuple[tuple[str, int], Upstream],
) -> None:
    address, upstream = proxy
    response = exchange(
        address,
        f"GET http://localhost:{upstream.port}/ HTTP/1.1\r\n"
        "Host: example.com\r\n\r\n".encode(),
    )
    assert response.startswith(b"HTTP/1.1 400")
    assert upstream.requests == []


def test_one_checked_request_per_connection(
    proxy: tuple[tuple[str, int], Upstream],
) -> None:
    address, upstream = proxy
    target = f"localhost:{upstream.port}"
    response = exchange(
        address,
        f"POST http://{target}/a HTTP/1.1\r\nHost: {target}\r\n"
        f"Content-Length: 4\r\nConnection: keep-alive\r\n\r\nbody"
        f"GET http://{target}/b HTTP/1.1\r\nHost: example.com\r\n\r\n".encode(),
    )
    head = response.split(b"\r\n\r\n")[0].lower()
    assert b"connection: close" in head
    assert b"keep-alive" not in head
    [sent] = upstream.requests
    assert sent.startswith(b"POST /a HTTP/1.1\r\n")
    assert b"Connection: close\r\n" in sent
    assert b"keep-alive" not in sent.lower()
    assert sent.endswith(b"\r\n\r\nbody")  # the second request was not sent


def test_a_missing_host_header_is_set_to_the_checked_site(
    proxy: tuple[tuple[str, int], Upstream],
) -> None:
    address, upstream = proxy
    request = f"GET http://localhost:{upstream.port}/ HTTP/1.0\r\n\r\n"
    exchange(address, request.encode())
    [sent] = upstream.requests
    assert f"Host: localhost:{upstream.port}\r\n".encode() in sent


@pytest.mark.parametrize(
    "request_line",
    [
        "GET http://exa\x1b[2Jmple.com/ HTTP/1.1",
        "POST http://localhost:1/ HTTP/1.1\r\nTransfer-Encoding: chunked",
    ],
)
def test_bad_host_names_and_chunked_bodies_are_refused(
    proxy: tuple[tuple[str, int], Upstream], request_line: str
) -> None:
    address, _ = proxy
    response = exchange(address, f"{request_line}\r\n\r\n".encode("latin-1"))
    assert response.startswith(b"HTTP/1.1 400")


@pytest.mark.parametrize(
    "headers",
    [
        "Host: localhost:{port}\r\nHost: example.com",
        "Host: localhost:{port}\r\nhost : example.com",
        "Content-Length: 4\r\nContent-Length: 0",
    ],
)
def test_repeated_host_or_length_headers_are_refused(
    proxy: tuple[tuple[str, int], Upstream], headers: str
) -> None:
    # The upstream could read the copy the proxy did not check.
    address, upstream = proxy
    request = (
        f"POST http://localhost:{upstream.port}/ HTTP/1.1\r\n"
        + headers.format(port=upstream.port)
        + "\r\n\r\nbody"
    )
    response = exchange(address, request.encode())
    assert response.startswith(b"HTTP/1.1 400")
    assert upstream.requests == []


@pytest.mark.parametrize(
    "headers",
    [
        "Host: localhost:{port}\r\n example.com",
        "X-A: 1\r\n\tHost: example.com",
    ],
)
def test_folded_header_lines_are_refused(
    proxy: tuple[tuple[str, int], Upstream], headers: str
) -> None:
    # A lenient upstream could join a folded line into an unchecked header.
    address, upstream = proxy
    request = (
        f"GET http://localhost:{upstream.port}/ HTTP/1.1\r\n"
        + headers.format(port=upstream.port)
        + "\r\n\r\n"
    )
    response = exchange(address, request.encode())
    assert response.startswith(b"HTTP/1.1 400")
    assert b"folded" in response
    assert upstream.requests == []


def test_the_proxy_stays_valid_python_3_7() -> None:
    """It runs on the base image's own python3: no syntax newer than 3.7,
    which `ast.parse(feature_version=...)` misses for context managers."""
    source = Path(sandbox_proxy.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 7))
    lines = source.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.With) and len(node.items) > 1:
            head = lines[node.lineno - 1].strip()
            assert not head.startswith("with ("), f"line {node.lineno}: {head}"


def _query(name: str, flags: int = 0x0100, questions: int = 1) -> bytes:
    """A DNS query for `name` (type A), recursion desired."""
    labels = b"".join(
        len(part).to_bytes(1, "big") + part.encode() for part in name.split(".") if part
    )
    return (
        b"\x12\x34"
        + flags.to_bytes(2, "big")
        + questions.to_bytes(2, "big")
        + bytes(6)
        + labels
        + b"\x00\x00\x01\x00\x01"
    )


@pytest.mark.parametrize(
    ("name", "host_access", "allowed"),
    [
        ("mysql", False, True),
        ("app-db_1", False, True),
        ("MySQL", False, True),
        ("github.com", False, False),  # the proxy resolves what it connects to
        ("c2VjcmV0.attacker.example", False, False),  # data in a lookup
        ("host.docker.internal", False, False),
        ("host.docker.internal", True, True),
        ("gateway.docker.internal", True, True),
        ("attacker.example", True, False),
        ("-x", False, False),
        ("", False, False),
    ],
)
def test_only_service_names_are_looked_up(
    name: str, host_access: bool, allowed: bool
) -> None:
    assert sandbox_proxy.dns_allowed(name.lower(), host_access) is allowed


def test_a_refused_lookup_gets_no_such_name() -> None:
    query = _query("secret.attacker.example")
    question = sandbox_proxy.dns_question(query)
    assert question == ("secret.attacker.example", len(query))
    answer = sandbox_proxy.Dns("192.0.2.1", host_access=False).answer(query, tcp=False)
    assert answer is not None
    assert answer[:2] == b"\x12\x34"  # the query's id
    flags = int.from_bytes(answer[2:4], "big")
    assert flags & 0x8000 and flags & 0x0100 and flags & 0xF == 3  # NXDOMAIN
    assert answer[4:12] == b"\x00\x01" + bytes(6)
    assert answer[12:] == query[12:]  # the question, echoed


@pytest.mark.parametrize(
    "message",
    [
        b"",
        b"\x00" * 11,
        _query("mysql", flags=0x8100),  # a response, not a query
        _query("mysql", flags=0x2900),  # opcode 5 (update)
        _query("mysql", questions=2),
        _query("mysql")[:-3],  # cut off
        _query("mysql")[:12] + b"\xc0\x0c" + b"\x00\x01\x00\x01",  # a pointer
    ],
)
def test_anything_but_a_plain_query_is_dropped(message: bytes) -> None:
    assert sandbox_proxy.dns_question(message) is None
    assert (
        sandbox_proxy.Dns("192.0.2.1", host_access=False).answer(message, tcp=False)
        is None
    )


@pytest.mark.parametrize("tcp", [False, True])
def test_an_allowed_lookup_is_asked_of_the_sandboxs_dns_server(tcp: bool) -> None:
    kind = socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
    server = socket.socket(socket.AF_INET, kind)
    server.bind(("127.0.0.1", 0))
    if tcp:
        server.listen(1)

    def reply() -> None:
        if tcp:
            conn, _ = server.accept()
            length = int.from_bytes(conn.recv(2), "big")
            data = conn.recv(length)
            answer = b"ANSWER:" + data
            conn.sendall(len(answer).to_bytes(2, "big") + answer)
            conn.close()
        else:
            data, peer = server.recvfrom(512)
            server.sendto(b"ANSWER:" + data, peer)

    thread = threading.Thread(target=reply)
    thread.start()
    query = _query("mysql")
    dns = sandbox_proxy.Dns("127.0.0.1", False, server.getsockname()[1])
    answer = dns.answer(query, tcp=tcp)
    thread.join(5)
    server.close()
    assert answer == b"ANSWER:" + query


def test_the_dns_server_comes_from_resolv_conf(tmp_path: Path) -> None:
    conf = tmp_path / "resolv.conf"
    conf.write_text("search lan\nnameserver 127.0.0.11\noptions ndots:0\n")
    assert sandbox_proxy.upstream_dns(str(conf)) == "127.0.0.11"
    assert sandbox_proxy.upstream_dns(str(tmp_path / "none")) == "127.0.0.11"


def test_listed_domains_are_reachable_on_the_usual_ports_only(tmp_path: Path) -> None:
    listed = tmp_path / "domains"
    listed.write_text("github.com\napi.example.com:8443\n-github.com:22\n")
    rules = sandbox_proxy.Rules(str(listed), ["172.30.0.0/16"])
    assert rules.address("github.com", 443) == "github.com"
    assert rules.address("github.com", 80) == "github.com"
    assert rules.address("github.com", 22) is None  # denied on that port
    assert rules.address("github.com", 8080) is None
    assert rules.address("api.example.com", 8443) == "api.example.com"
    assert rules.address("api.example.com", 443) is None  # only the port listed
    with mock.patch.object(
        socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("172.30.0.5", 0))]
    ):
        assert rules.address("mysql", 3306) == "172.30.0.5"  # services: any port


def test_a_port_off_the_list_is_named_in_the_refusal(
    proxy: tuple[tuple[str, int], Upstream],
) -> None:
    address, upstream = proxy
    response = exchange(address, b"CONNECT localhost:9 HTTP/1.1\r\n\r\n")
    assert response.startswith(b"HTTP/1.1 403")
    assert b"agbox allow localhost:9" in response


def client_hello(name: str | None) -> bytes:
    """What a TLS client sends first, asking for `name`."""
    context = ssl.create_default_context()
    if name is None:
        context.check_hostname = False
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=name)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


def records(hello: bytes, size: int) -> bytes:
    """`hello` again, its handshake split over records of `size` bytes."""
    body = hello[5:]
    return b"".join(
        hello[:3] + len(part).to_bytes(2, "big") + part
        for part in (body[i : i + size] for i in range(0, len(body), size))
    )


def test_the_tls_server_name_is_read_from_the_client_hello() -> None:
    hello = client_hello("PyPI.org")
    assert sandbox_proxy.tls_server_name(hello) == "pypi.org"
    assert sandbox_proxy.tls_server_name(records(hello, 40)) == "pypi.org"
    assert sandbox_proxy.tls_server_name(client_hello(None)) is None
    assert sandbox_proxy.tls_server_name(b"SSH-2.0-OpenSSH_9.6\r\n") is None
    assert sandbox_proxy.tls_server_name(hello[:60]) is None  # cut short


def test_a_client_hello_is_read_whole_even_in_pieces() -> None:
    hello = records(client_hello("pypi.org"), 40)
    a, b = socket.socketpair()
    with a, b:
        a.settimeout(5)
        b.sendall(hello[20:])
        assert sandbox_proxy.client_hello(a, hello[:20]) == hello
        b.sendall(b"GET / HTTP/1.1\r\n")
        assert sandbox_proxy.client_hello(a, b"") == b"GET / HTTP/1.1\r\n"


@pytest.mark.parametrize(
    ("name", "passed"), [("localhost", True), ("example.com", False), (None, False)]
)
def test_a_tunnel_must_ask_tls_for_the_site_it_was_allowed(
    proxy: tuple[tuple[str, int], Upstream], name: str | None, passed: bool
) -> None:
    address, upstream = proxy
    hello = client_hello(name)
    with mock.patch.object(sandbox_proxy, "HTTPS_PORT", upstream.port):
        response = exchange(
            address,
            f"CONNECT localhost:{upstream.port} HTTP/1.1\r\n\r\n".encode() + hello,
        )
    assert response.startswith(b"HTTP/1.1 200")
    for _ in range(100):
        if upstream.requests:
            break
        threading.Event().wait(0.05)
    # Refused: the upstream connection is closed before anything is sent.
    assert [r for r in upstream.requests if r] == ([hello] if passed else [])


def _credential_port(
    tmp_path: Path, token: str, header: str
) -> Iterator[tuple[tuple[str, int], Upstream]]:
    """The proxy's credential port, sending on to a local web server in place
    of the API, which records the hosts it was asked to connect to."""
    upstream = Upstream()

    class Handler(sandbox_proxy.CredentialHandler):
        host = "api.anthropic.com"
        paths = ("/v1/messages", "/v1/models")

        def open_upstream(self, host: str) -> socket.socket:
            upstream.hosts.append(host)
            return socket.create_connection(("127.0.0.1", upstream.port))

    Handler.token = token
    Handler.header = sandbox_proxy.CREDENTIAL_HEADERS[header]
    with mock.patch.object(sandbox_proxy, "BLOCKED_LOG", str(tmp_path / "blocked")):
        server = sandbox_proxy.Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server.server_address[:2], upstream
        server.shutdown()
        server.server_close()


@pytest.fixture
def credential_port(tmp_path: Path) -> Iterator[tuple[tuple[str, int], Upstream]]:
    """With a subscription token, sent as a Bearer token."""
    yield from _credential_port(tmp_path, "sk-ant-oat01-real", "bearer")


@pytest.fixture
def api_key_port(tmp_path: Path) -> Iterator[tuple[tuple[str, int], Upstream]]:
    """With an API key, sent as x-api-key."""
    yield from _credential_port(tmp_path, "sk-ant-api03-real", "x-api-key")


def test_the_proxy_knows_every_header_form_agents_name() -> None:
    from agentic_sandboxes.agents import AGENTS

    for agent in AGENTS.values():
        for kind in agent.credential.kinds if agent.credential else ():
            assert kind.header in sandbox_proxy.CREDENTIAL_HEADERS
            assert kind.placeholder.startswith(kind.prefix)


def test_the_token_replaces_the_placeholder_on_the_way_to_the_api(
    credential_port: tuple[tuple[str, int], Upstream],
) -> None:
    address, upstream = credential_port
    response = exchange(
        address,
        b"POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:3129\r\n"
        b"Authorization: Bearer sk-ant-oat01-placeholder\r\nX-Api-Key: nope\r\n"
        b"anthropic-beta: oauth-2025-04-20\r\nContent-Length: 4\r\n"
        b"Connection: keep-alive\r\n\r\nbody",
    )
    assert response.startswith(b"HTTP/1.1 200")
    assert b"connection: close" in response.lower()
    [sent] = upstream.requests
    head = sent.split(b"\r\n\r\n")[0].decode()
    assert head.startswith("POST /v1/messages?beta=true HTTP/1.1\r\n")
    assert "Authorization: Bearer sk-ant-oat01-real" in head
    assert "placeholder" not in head
    assert "x-api-key" not in head.lower()
    assert "Host: api.anthropic.com" in head
    assert "anthropic-beta: oauth-2025-04-20" in head
    assert sent.endswith(b"\r\n\r\nbody")


def test_an_api_key_goes_as_x_api_key_and_nothing_else_the_agent_sent(
    api_key_port: tuple[tuple[str, int], Upstream],
) -> None:
    address, upstream = api_key_port
    response = exchange(
        address,
        b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:3129\r\n"
        b"x-api-key: sk-ant-api03-placeholder\r\nX-API-KEY: second\r\n"
        b"Authorization: Bearer sk-ant-oat01-other\r\n"
        b"Proxy-Authorization: Basic other\r\nContent-Length: 0\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 200")
    [sent] = upstream.requests
    lines = sent.split(b"\r\n\r\n")[0].decode().split("\r\n")
    credentials = [
        line
        for line in lines
        if line.lower().startswith(("x-api-key:", "authorization:", "proxy-"))
    ]
    assert credentials == ["x-api-key: sk-ant-api03-real"]


def test_the_api_host_is_the_only_one_reached(
    credential_port: tuple[tuple[str, int], Upstream],
) -> None:
    address, upstream = credential_port
    exchange(
        address,
        b"GET /v1/models HTTP/1.1\r\nHost: evil.example\r\n\r\n",
    )
    [sent] = upstream.requests
    assert upstream.hosts == ["api.anthropic.com"]
    assert b"Host: api.anthropic.com\r\n" in sent
    assert b"Host: evil.example" not in sent


def test_a_chunked_body_is_sent_on_whole_and_alone(
    credential_port: tuple[tuple[str, int], Upstream],
) -> None:
    address, upstream = credential_port
    body = b"4\r\nab\r\n\r\n3;x=1\r\ncde\r\n0\r\n\r\n"
    exchange(
        address,
        b"POST /v1/messages HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
        + body
        + b"GET /v1/models HTTP/1.1\r\n\r\n",
    )
    [sent] = upstream.requests
    # Chunk extensions are left out: the server reads the sizes the proxy read.
    assert sent.endswith(b"\r\n\r\n4\r\nab\r\n\r\n3\r\ncde\r\n0\r\n\r\n")


@pytest.mark.parametrize(
    "body",
    [
        b"0x4\r\nabcd\r\n0\r\n\r\n",
        b"+4\r\nabcd\r\n0\r\n\r\n",
        b"-4\r\nabcd\r\n0\r\n\r\n",
        b"1_0\r\n0123456789abcdef\r\n0\r\n\r\n",
        b" 4\r\nabcd\r\n0\r\n\r\n",
        b"4\r\nabcdXY0\r\n\r\n",
    ],
)
def test_a_chunk_size_or_end_read_otherwise_by_another_parser_stops_the_body(
    credential_port: tuple[tuple[str, int], Upstream], body: bytes
) -> None:
    address, upstream = credential_port
    exchange(
        address,
        b"POST /v1/messages HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" + body,
    )
    for sent in upstream.requests:
        assert not sent.endswith(b"0\r\n\r\n")


def test_trailers_are_not_sent_on(
    credential_port: tuple[tuple[str, int], Upstream],
) -> None:
    address, upstream = credential_port
    exchange(
        address,
        b"POST /v1/messages HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"2\r\nab\r\n0\r\nX-Trailer: 1\r\n\r\n",
    )
    [sent] = upstream.requests
    assert sent.endswith(b"2\r\nab\r\n0\r\n\r\n")
    assert b"X-Trailer" not in sent


# A head a lenient server reads as two requests, or with a header the proxy
# did not see: the second would get the token the proxy adds.
SMUGGLED_HEADS = [
    "{line}\nX: y\n\nPOST /other HTTP/1.1",
    "{line}\r\nX-A: b\n\nGET /other HTTP/1.1",
    "{line}\r\nX-A: b\rHost: evil.example",
    "{line}\r\nX-A: b\x00",
    "{line}\r\nHost : evil.example",
    "{line}\r\nAuthorization\t: Basic other",
    "{line}\r\n folded",
    "{line}\r\nno colon",
    "{line}\r\n: empty name",
    "{line}\r\nX(A): b",
]


@pytest.mark.parametrize("head", SMUGGLED_HEADS)
def test_a_head_another_parser_could_split_is_refused_at_the_credential_port(
    credential_port: tuple[tuple[str, int], Upstream], head: str
) -> None:
    address, upstream = credential_port
    request = head.format(line="GET /v1/models HTTP/1.1") + "\r\n\r\n"
    response = exchange(address, request.encode("latin-1"))
    assert response.startswith(b"HTTP/1.1 400")
    assert upstream.requests == []


@pytest.mark.parametrize(
    "line",
    [
        "GET /v1/models HTTP/1.1\nX: y",
        "GET /v1/models HTTP/2.0",
        "GET /v1/models FOO",
        "GET /v1/models HTTP/1.1 extra",
        "GET  /v1/models HTTP/1.1",
        "GET\t/v1/models HTTP/1.1",
        "GET /v1/models",
    ],
)
def test_only_a_plain_http_1_request_line_goes_through(
    credential_port: tuple[tuple[str, int], Upstream], line: str
) -> None:
    address, upstream = credential_port
    response = exchange(address, f"{line}\r\n\r\n".encode("latin-1"))
    assert response.startswith(b"HTTP/1.1 400")
    assert upstream.requests == []


@pytest.mark.parametrize("length", ["+4", "4_0", "0x4", "-1", "", "4 4"])
def test_only_a_plain_content_length_goes_through(
    credential_port: tuple[tuple[str, int], Upstream], length: str
) -> None:
    address, upstream = credential_port
    request = f"POST /v1/messages HTTP/1.1\r\nContent-Length: {length}\r\n\r\nbody"
    response = exchange(address, request.encode())
    assert response.startswith(b"HTTP/1.1 400")
    assert upstream.requests == []


@pytest.mark.parametrize(
    "target",
    [
        "/api/oauth/claude_cli/create_api_key",
        "/v1/messagesx",
        "/",
        "/v1/messages/../../api/oauth/profile",
        "/v1/messages/%2E%2E/x",
        "http://example.com/v1/messages",
    ],
)
def test_only_the_agents_api_paths_go_through(
    credential_port: tuple[tuple[str, int], Upstream], target: str
) -> None:
    address, upstream = credential_port
    response = exchange(address, f"POST {target} HTTP/1.1\r\n\r\n".encode())
    assert response.startswith(b"HTTP/1.1 403")
    assert upstream.requests == []


@pytest.mark.parametrize("method", ["TRACE", "PUT", "DELETE", "CONNECT"])
def test_only_get_and_post_go_through(
    credential_port: tuple[tuple[str, int], Upstream], method: str
) -> None:
    address, upstream = credential_port
    response = exchange(address, f"{method} /v1/messages HTTP/1.1\r\n\r\n".encode())
    assert response.startswith(b"HTTP/1.1 405")
    assert upstream.requests == []


def test_strict_outbound_keeps_a_denied_api_denied(
    credential_port: tuple[tuple[str, int], Upstream], tmp_path: Path
) -> None:
    address, upstream = credential_port
    listed = tmp_path / "list"
    listed.write_text("anthropic.com\n-api.anthropic.com\n")
    rules = sandbox_proxy.Rules(str(listed))
    with (
        mock.patch.object(sandbox_proxy.CredentialHandler, "strict", True),
        mock.patch.object(sandbox_proxy.CredentialHandler, "rules", rules, create=True),
    ):
        response = exchange(address, b"POST /v1/messages HTTP/1.1\r\n\r\n")
        assert response.startswith(b"HTTP/1.1 403")
        listed.write_text("anthropic.com\n")
        response = exchange(address, b"POST /v1/messages HTTP/1.1\r\n\r\n")
        assert response.startswith(b"HTTP/1.1 200")
    assert len(upstream.requests) == 1


@pytest.mark.parametrize("header", ["", "basic", "Authorization"])
def test_the_credential_port_is_served_only_with_a_known_kind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, header: str
) -> None:
    token = tmp_path / "credential"
    token.write_text("sk-ant-oat01-real\n")
    monkeypatch.setenv("AGBOX_CREDENTIAL_HOST", "api.anthropic.com")
    monkeypatch.setenv("AGBOX_CREDENTIAL_HEADER", header)
    with (
        mock.patch.object(sandbox_proxy, "CREDENTIAL_FILE", str(token)),
        mock.patch.object(sandbox_proxy, "upstream_dns", return_value="127.0.0.1"),
        mock.patch.object(sandbox_proxy, "DnsUdpServer"),
        mock.patch.object(sandbox_proxy, "Server"),
        pytest.raises(SystemExit, match="no known kind"),
    ):
        sandbox_proxy.serve()


def test_the_credential_port_is_served_only_with_a_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty = tmp_path / "credential"
    empty.write_text("\n")
    monkeypatch.setenv("AGBOX_CREDENTIAL_HOST", "api.anthropic.com")
    with (
        mock.patch.object(sandbox_proxy, "CREDENTIAL_FILE", str(empty)),
        mock.patch.object(sandbox_proxy, "upstream_dns", return_value="127.0.0.1"),
        mock.patch.object(sandbox_proxy, "DnsUdpServer"),
        mock.patch.object(sandbox_proxy, "Server"),
        pytest.raises(SystemExit),
    ):
        sandbox_proxy.serve()


@pytest.fixture
def git_port(tmp_path: Path) -> Iterator[tuple[tuple[str, int], Upstream]]:
    """The proxy's git port for bitbucket.org/team/app and the repositories
    under example.com/group, sending on to a local web server in place of
    the hosts."""
    upstream = Upstream()
    app, group = ("bitbucket.org", "team/app", False), ("example.com", "group", True)

    class Handler(sandbox_proxy.GitHandler):
        repos = (app, group)
        # Its own remote has an SSH key: no token from the group's pattern.
        excluded = frozenset({("example.com", "group/keyed")})
        tokens = {
            app: "Basic eC10b2tlbi1hdXRoOnNlY3JldA==",
            group: "Basic Z3JvdXA6dG9rZW4=",
        }

        def open_upstream(self, host: str) -> socket.socket:
            assert host in ("bitbucket.org", "example.com")
            return socket.create_connection(("127.0.0.1", upstream.port))

    with mock.patch.object(sandbox_proxy, "BLOCKED_LOG", str(tmp_path / "blocked")):
        server = sandbox_proxy.Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server.server_address[:2], upstream
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    ("request_line", "sent_line"),
    [
        (
            "GET /bitbucket.org/team/app.git/info/refs?service=git-receive-pack",
            "GET /team/app.git/info/refs?service=git-receive-pack",
        ),
        (
            "POST /bitbucket.org/team/app.git/git-receive-pack",
            "POST /team/app.git/git-receive-pack",
        ),
        (
            "POST /bitbucket.org/team/app.git/git-upload-pack",
            "POST /team/app.git/git-upload-pack",
        ),
        (
            "GET /bitbucket.org/team/app/info/refs?service=git-upload-pack",
            "GET /team/app/info/refs?service=git-upload-pack",
        ),
    ],
)
def test_a_listed_repositorys_git_requests_get_the_token(
    git_port: tuple[tuple[str, int], Upstream], request_line: str, sent_line: str
) -> None:
    address, upstream = git_port
    response = exchange(
        address,
        f"{request_line} HTTP/1.1\r\nHost: 127.0.0.1:3130\r\n"
        "Authorization: Basic bm9wZQ==\r\nExpect: 100-continue\r\n"
        "Content-Length: 4\r\n\r\nbody".encode(),
    )
    assert response.startswith(b"HTTP/1.1 200")
    [sent] = upstream.requests
    head = sent.split(b"\r\n\r\n")[0].decode()
    assert head.startswith(sent_line + " HTTP/1.1\r\n")
    assert "Host: bitbucket.org" in head
    assert "Authorization: Basic eC10b2tlbi1hdXRoOnNlY3JldA==" in head
    assert "bm9wZQ" not in head
    assert "expect" not in head.lower()


@pytest.mark.parametrize(
    "request_line",
    [
        "POST /bitbucket.org/team/other.git/git-receive-pack",
        "POST /bitbucket.org/team/app-other.git/git-receive-pack",
        "POST /github.com/team/app.git/git-receive-pack",
        "GET /bitbucket.org/team/app.git/HEAD",  # dumb HTTP
        "GET /bitbucket.org/team/app.git/git-receive-pack",
        "POST /bitbucket.org/team/app.git/info/refs",
        "POST /bitbucket.org/team/app.git/../other.git/git-receive-pack",
        "POST /bitbucket.org/team/app.git/%2e%2e/other.git/git-receive-pack",
        "GET /bitbucket.org/api/2.0/repositories",
        "POST /example.com/groupx/app.git/git-upload-pack",
        "POST /example.com/group/git-upload-pack",  # the group itself: no repo
        "GET /example.com/api/v4/projects",
        "POST /example.com/group/a%2Fb.git/git-upload-pack",
    ],
)
def test_nothing_else_goes_through_the_git_port(
    git_port: tuple[tuple[str, int], Upstream], request_line: str
) -> None:
    address, upstream = git_port
    response = exchange(address, f"{request_line} HTTP/1.1\r\n\r\n".encode())
    assert response.startswith(b"HTTP/1.1 403")
    assert upstream.requests == []


def test_a_refused_repository_says_how_to_allow_it(
    git_port: tuple[tuple[str, int], Upstream],
) -> None:
    address, _ = git_port
    response = exchange(
        address, b"POST /bitbucket.org/team/other.git/git-receive-pack HTTP/1.1\r\n\r\n"
    )
    assert b"bitbucket.org/team/other is not a repository git.access" in response
    assert b"example.com/group/*" in response


def test_git_tokens_become_basic_authorization(tmp_path: Path) -> None:
    # One file per repository, numbered in AGBOX_GIT_REPOS's order.
    (tmp_path / "1").write_text("x-token-auth:secret\n")
    (tmp_path / "2").write_text("x-token-auth:\n")
    app, other = ("bitbucket.org", "team/app", False), ("example.com", "a", True)
    with mock.patch.object(sandbox_proxy, "GIT_TOKENS", str(tmp_path)):
        assert sandbox_proxy.git_tokens([app]) == {
            app: "Basic eC10b2tlbi1hdXRoOnNlY3JldA=="
        }
        with pytest.raises(SystemExit):
            sandbox_proxy.git_tokens([app, other])  # 2: empty
        with pytest.raises(SystemExit):
            sandbox_proxy.git_tokens([app, other, other])  # 3: missing


def test_git_repos_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "AGBOX_GIT_REPOS", "bitbucket.org/team/app example.com/a/b/* example.org/*"
    )
    assert sandbox_proxy.git_repos() == [
        ("bitbucket.org", "team/app", False),
        ("example.com", "a/b", True),
        ("example.org", "", True),
    ]


def test_a_repository_under_a_pattern_gets_its_token(
    git_port: tuple[tuple[str, int], Upstream],
) -> None:
    address, upstream = git_port
    response = exchange(
        address,
        b"POST /example.com/group/sub/app.git/git-receive-pack HTTP/1.1\r\n"
        b"Content-Length: 0\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 200")
    [sent] = upstream.requests
    assert sent.startswith(b"POST /group/sub/app.git/git-receive-pack HTTP/1.1\r\n")
    assert b"Authorization: Basic Z3JvdXA6dG9rZW4=" in sent


@pytest.mark.parametrize("head", SMUGGLED_HEADS)
def test_a_head_another_parser_could_split_is_refused_at_the_git_port(
    git_port: tuple[tuple[str, int], Upstream], head: str
) -> None:
    address, upstream = git_port
    line = "GET /bitbucket.org/team/app.git/info/refs?service=git-upload-pack HTTP/1.1"
    request = head.format(line=line) + "\r\n\r\n"
    response = exchange(address, request.encode("latin-1"))
    assert response.startswith(b"HTTP/1.1 400")
    assert upstream.requests == []


def test_a_repository_whose_remote_has_a_key_gets_no_token_from_a_pattern(
    git_port: tuple[tuple[str, int], Upstream],
) -> None:
    address, upstream = git_port
    response = exchange(
        address,
        b"GET /example.com/group/keyed.git/info/refs?service=git-upload-pack "
        b"HTTP/1.1\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 403")
    assert upstream.requests == []
    exchange(
        address,
        b"GET /example.com/group/other.git/info/refs?service=git-upload-pack "
        b"HTTP/1.1\r\n\r\n",
    )
    assert len(upstream.requests) == 1


def test_excluded_repositories_come_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGBOX_GIT_EXCLUDED", "github.com/me/app example.com/a/b/c")
    assert sandbox_proxy.git_excluded() == [
        ("github.com", "me/app"),
        ("example.com", "a/b/c"),
    ]


@contextlib.contextmanager
def _git_server(
    tmp_path: Path,
    repos: tuple[tuple[str, str, bool], ...],
    excluded: frozenset[tuple[str, str]],
    own: frozenset[tuple[str, str, bool]] = frozenset(),
) -> Iterator[tuple[tuple[str, int], Upstream]]:
    """A git port with these entries (each token names its entry); `own`:
    those made for a remote of the folder (AGBOX_GIT_OWN)."""
    upstream = Upstream()

    class Handler(sandbox_proxy.GitHandler):
        def open_upstream(self, host: str) -> socket.socket:
            return socket.create_connection(("127.0.0.1", upstream.port))

    Handler.repos = repos
    Handler.excluded = excluded
    Handler.own = own
    Handler.tokens = {entry: "Basic " + "/".join(map(str, entry)) for entry in repos}
    with mock.patch.object(sandbox_proxy, "BLOCKED_LOG", str(tmp_path / "blocked")):
        server = sandbox_proxy.Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server.server_address[:2], upstream
        server.shutdown()
        server.server_close()


def _refs(address: tuple[str, int], repo: str) -> bytes:
    return exchange(
        address,
        f"GET /github.com/{repo}/info/refs?service=git-upload-pack "
        "HTTP/1.1\r\n\r\n".encode(),
    )


@pytest.mark.parametrize(
    "repo", ["team/secret.git", "team/Secret.git", "team/secret.git.git", "Team/SECRET"]
)
def test_an_excluded_repository_gets_no_pattern_token_in_any_spelling(
    tmp_path: Path, repo: str
) -> None:
    pattern = ("github.com", "team", True)
    excluded = frozenset({("github.com", "team/secret")})
    with _git_server(tmp_path, (pattern,), excluded) as (address, upstream):
        assert _refs(address, repo).startswith(b"HTTP/1.1 403")
        assert upstream.requests == []
        _refs(address, "team/other.git")
        assert len(upstream.requests) == 1


def test_an_exclusion_read_from_the_environment_is_compared_alike(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A remote written git@github.com:Team/Secret.git is excluded as written.
    monkeypatch.setenv("AGBOX_GIT_EXCLUDED", "GitHub.com/Team/Secret.git")
    assert sandbox_proxy.git_excluded() == [("github.com", "team/secret")]


def test_a_token_given_to_an_excluded_repository_by_name_still_goes(
    tmp_path: Path,
) -> None:
    # origin (SSH key) excludes team/app from the pattern; upstream, the same
    # repository over HTTPS, has a token of its own.
    own, pattern = ("github.com", "team/app", False), ("github.com", "team", True)
    excluded = frozenset({("github.com", "team/app")})
    with _git_server(tmp_path, (own, pattern), excluded, frozenset({own})) as (
        address,
        upstream,
    ):
        assert _refs(address, "team/App.git").startswith(b"HTTP/1.1 200")
        [sent] = upstream.requests
        assert b"Authorization: Basic github.com/team/app/False\r\n" in sent


def test_a_url_entry_gives_an_excluded_repository_no_token(tmp_path: Path) -> None:
    # git.access: {origin: deploy (SSH key), "github.com/team/app": tok}: the
    # URL entry is no route of origin's own, so the git port refuses it.
    entry = ("github.com", "team/app", False)
    excluded = frozenset({("github.com", "team/app")})
    with _git_server(tmp_path, (entry,), excluded) as (address, upstream):
        assert _refs(address, "team/app.git").startswith(b"HTTP/1.1 403")
        assert upstream.requests == []


def test_own_entries_come_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGBOX_GIT_OWN", "github.com/team/app github.com/team/*")
    assert sandbox_proxy.git_repos("AGBOX_GIT_OWN") == [
        ("github.com", "team/app", False),
        ("github.com", "team", True),
    ]


def test_the_most_specific_entry_wins_in_any_spelling(tmp_path: Path) -> None:
    wide, narrow = ("github.com", "", True), ("github.com", "team", True)
    with _git_server(tmp_path, (wide, narrow), frozenset()) as (address, upstream):
        _refs(address, "Team/app.git")
        [sent] = upstream.requests
        assert b"Authorization: Basic github.com/team/True\r\n" in sent


@pytest.fixture
def api_port(tmp_path: Path) -> Iterator[tuple[tuple[str, int], Upstream]]:
    """The proxy's API port for api.bitbucket.org (Basic, GET and POST) and
    api.example.com (Bearer, GET only), sending on to a local web server in
    place of the hosts."""
    upstream = Upstream()

    class Handler(sandbox_proxy.ApiHandler):
        apis = {
            "api.bitbucket.org": ("Basic dXNlcjpzZWNyZXQ=", ("GET", "POST")),
            "api.example.com": ("Bearer secret", ("GET",)),
        }

        def open_upstream(self, host: str) -> socket.socket:
            assert host in self.apis
            return socket.create_connection(("127.0.0.1", upstream.port))

    with mock.patch.object(sandbox_proxy, "BLOCKED_LOG", str(tmp_path / "blocked")):
        server = sandbox_proxy.Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server.server_address[:2], upstream
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    ("request_line", "sent_line", "host", "authorization"),
    [
        (
            "GET /api.bitbucket.org/2.0/repositories/team?q=x",
            "GET /2.0/repositories/team?q=x",
            "api.bitbucket.org",
            "Basic dXNlcjpzZWNyZXQ=",
        ),
        (
            "POST /API.Bitbucket.org/2.0/pullrequests",
            "POST /2.0/pullrequests",
            "api.bitbucket.org",
            "Basic dXNlcjpzZWNyZXQ=",
        ),
        ("GET /api.example.com/v1", "GET /v1", "api.example.com", "Bearer secret"),
    ],
)
def test_a_listed_apis_calls_get_its_token(
    api_port: tuple[tuple[str, int], Upstream],
    request_line: str,
    sent_line: str,
    host: str,
    authorization: str,
) -> None:
    address, upstream = api_port
    response = exchange(
        address,
        f"{request_line} HTTP/1.1\r\nHost: 127.0.0.1:3131\r\n"
        "Authorization: Basic bm9wZQ==\r\nContent-Length: 4\r\n\r\nbody".encode(),
    )
    assert response.startswith(b"HTTP/1.1 200")
    [sent] = upstream.requests
    head = sent.split(b"\r\n\r\n")[0].decode()
    assert head.startswith(sent_line + " HTTP/1.1\r\n")
    assert f"Host: {host}" in head
    assert f"Authorization: {authorization}" in head
    assert "bm9wZQ" not in head


@pytest.mark.parametrize(
    ("request_line", "status"),
    [
        ("GET /api.github.com/user", b"403"),
        ("GET //evil.example/x", b"403"),
        ("GET /api.bitbucket.org@evil.example/x", b"403"),
        ("GET /evil.example/api.bitbucket.org/x", b"403"),
        ("GET http://api.bitbucket.org/2.0/user", b"403"),
        ("GET /api.bitbucket.org/2.0/../../evil", b"403"),
        ("GET /api.bitbucket.org/%2e%2e/x", b"403"),
        ("DELETE /api.bitbucket.org/2.0/repositories/team/app", b"405"),
        ("POST /api.example.com/v1", b"405"),  # GET only
        ("TRACE /api.bitbucket.org/2.0/user", b"405"),
        ("OPTIONS /api.bitbucket.org/2.0/user", b"405"),
        ("CONNECT api.bitbucket.org:443", b"405"),
    ],
)
def test_nothing_else_goes_through_the_api_port(
    api_port: tuple[tuple[str, int], Upstream], request_line: str, status: bytes
) -> None:
    address, upstream = api_port
    response = exchange(address, f"{request_line} HTTP/1.1\r\n\r\n".encode())
    assert response.startswith(b"HTTP/1.1 " + status)
    assert upstream.requests == []


def test_a_refused_api_says_how_to_allow_it(
    api_port: tuple[tuple[str, int], Upstream],
) -> None:
    address, _ = api_port
    response = exchange(address, b"GET /api.github.com/user HTTP/1.1\r\n\r\n")
    assert b"api.github.com gets no token" in response
    assert b"give its MCP server `auth:`" in response
    assert b"api.bitbucket.org, api.example.com" in response
    response = exchange(address, b"POST /api.example.com/v1 HTTP/1.1\r\n\r\n")
    assert b"only GET go to api.example.com" in response


def test_a_head_another_parser_could_split_is_refused_at_the_api_port(
    api_port: tuple[tuple[str, int], Upstream],
) -> None:
    address, upstream = api_port
    response = exchange(
        address,
        b"GET /api.bitbucket.org/x HTTP/1.1\r\nX: a\rGET /evil HTTP/1.1\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 400")
    assert upstream.requests == []


def test_strict_outbound_keeps_a_denied_api_host_denied(
    api_port: tuple[tuple[str, int], Upstream], tmp_path: Path
) -> None:
    address, upstream = api_port
    listed = tmp_path / "list"
    listed.write_text("-api.bitbucket.org\n")
    rules = sandbox_proxy.Rules(str(listed))
    with (
        mock.patch.object(sandbox_proxy.ApiHandler, "strict", True),
        mock.patch.object(sandbox_proxy.ApiHandler, "rules", rules, create=True),
    ):
        response = exchange(address, b"GET /api.bitbucket.org/x HTTP/1.1\r\n\r\n")
    assert response.startswith(b"HTTP/1.1 403")
    assert upstream.requests == []


def test_api_tokens_become_basic_or_bearer_authorization(tmp_path: Path) -> None:
    # One file per host, numbered in AGBOX_API_HOSTS's order.
    (tmp_path / "1").write_text("user:secret\n")
    (tmp_path / "2").write_text("x-token-auth:abc:def\n")
    (tmp_path / "3").write_text("user:\n")
    basic = ("api.bitbucket.org", "basic", ("GET",))
    bearer = ("api.example.com", "bearer", ("GET", "POST"))
    with mock.patch.object(sandbox_proxy, "API_TOKENS", str(tmp_path)):
        assert sandbox_proxy.api_tokens([basic, bearer]) == {
            "api.bitbucket.org": ("Basic dXNlcjpzZWNyZXQ=", ("GET",)),
            "api.example.com": ("Bearer abc:def", ("GET", "POST")),
        }
        with pytest.raises(SystemExit):
            sandbox_proxy.api_tokens([basic, bearer, basic])  # 3: empty token
        with pytest.raises(SystemExit):
            sandbox_proxy.api_tokens([basic, bearer, basic, basic])  # 4: missing
        with pytest.raises(SystemExit):
            sandbox_proxy.api_tokens([("a.example", "digest", ("GET",))])


def test_api_hosts_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "AGBOX_API_HOSTS", "api.bitbucket.org:basic:GET,POST api.example.com:bearer:GET"
    )
    assert sandbox_proxy.api_hosts() == [
        ("api.bitbucket.org", "basic", ("GET", "POST")),
        ("api.example.com", "bearer", ("GET",)),
    ]


def test_the_api_port_is_the_one_the_settings_name() -> None:
    from agentic_sandboxes import config

    assert sandbox_proxy.API_LISTEN == ("127.0.0.1", config.API_PORT)
