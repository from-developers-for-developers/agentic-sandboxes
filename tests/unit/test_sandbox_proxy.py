# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import ast
import socket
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
    listed.write_text("localhost\n")
    upstream = Upstream()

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
