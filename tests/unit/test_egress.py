# SPDX-License-Identifier: GPL-3.0-or-later
"""The egress log: what the proxy writes of the connections it makes, where a
strict sandbox gets it from, and what `agbox egress-log` makes of it."""

from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import config as cfg
from agentic_sandboxes import egress, generate, sandbox_mcplog, sandbox_proxy
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.cli import domains, egresslog
from agentic_sandboxes.cli.parser import build_parser
from tests.helpers import commit, edit_config, project

CLAUDE = AGENTS["claude"]


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return commit(project(tmp_path))


# ---- what the proxy writes


class Server:
    """Answers each connection with `reply` once it got something ending in
    `request`, then closes it or keeps it open until the client closes."""

    def __init__(self, reply: bytes, request: bytes, hold: bool) -> None:
        self.reply = reply
        self.request = request
        self.hold = hold
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            with connection:
                data = b""
                while not data or not data.endswith(self.request):
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                connection.sendall(self.reply)
                while self.hold and connection.recv(65536):
                    pass


class Proxy:
    def __init__(self, tmp_path: Path, handler: type, server: Server) -> None:
        self.path = tmp_path / "log"
        descriptor = os.open(self.path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        self.egress = sandbox_proxy.Egress(sandbox_mcplog.LogFile(descriptor))
        listed = tmp_path / "domains"
        listed.write_text(f"localhost:{server.port}\n")
        self.upstream = server

        class Handler(handler):  # type: ignore[misc]
            rules = sandbox_proxy.Rules(str(listed))
            egress = self.egress

        self.server = sandbox_proxy.Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def connect(self) -> socket.socket:
        return socket.create_connection(self.server.server_address[:2], timeout=5)

    def entries(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.path.read_text().splitlines()]

    def closed(self) -> dict[str, Any]:
        """The entry of the one connection, once it is over."""
        found = until(lambda: [e for e in self.entries() if e["state"] == "closed"])
        assert len(found) == 1
        return found[0]


def until(look: Callable[[], Any]) -> Any:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        found = look()
        if found:
            return found
        time.sleep(0.01)
    raise AssertionError("nothing came")


@pytest.fixture
def start(tmp_path: Path) -> Iterator[Callable[..., Proxy]]:
    started: list[Proxy] = []

    def make(
        handler: type = sandbox_proxy.Handler,
        reply: bytes = b"",
        request: bytes = b"",
        hold: bool = False,
    ) -> Proxy:
        started.append(Proxy(tmp_path, handler, Server(reply, request, hold)))
        return started[-1]

    with mock.patch.object(sandbox_proxy, "BLOCKED_LOG", str(tmp_path / "blocked")):
        yield make
        for proxy in started:
            proxy.server.shutdown()
            proxy.server.server_close()
            proxy.upstream.socket.close()


def tunnel(proxy: Proxy, host: str = "localhost") -> socket.socket:
    client = proxy.connect()
    client.sendall(f"CONNECT {host}:{proxy.upstream.port} HTTP/1.1\r\n\r\n".encode())
    assert client.recv(65536).startswith(b"HTTP/1.1 200")
    return client


def test_a_tunnel_is_logged_with_its_bytes_and_nothing_of_them(
    start: Callable[..., Proxy],
) -> None:
    proxy = start(reply=b"answer", hold=True)
    with tunnel(proxy, "LocalHost") as client:
        client.sendall(b"canary-sent")
        assert client.recv(65536) == b"answer"
    entry = proxy.closed()
    assert (entry["host"], entry["port"]) == ("localhost", proxy.upstream.port)
    assert (entry["via"], entry["sent"], entry["received"]) == ("tunnel", 11, 6)
    assert proxy.entries()[0]["state"] == "open"
    assert "canary" not in proxy.path.read_text()


def test_a_connection_held_open_is_logged_without_waiting_for_its_end(
    start: Callable[..., Proxy],
) -> None:
    proxy = start(reply=b"answer", hold=True)
    with tunnel(proxy) as client:
        client.sendall(b"x" * 1000)
        assert client.recv(65536) == b"answer"
        until(lambda: proxy.egress.open[1].received)
        proxy.egress.update()
        proxy.egress.update()  # nothing new: no line
        opened, counted = proxy.entries()
    assert (opened["id"], opened["sent"]) == (counted["id"], 0)
    assert (counted["state"], counted["sent"]) == ("open", 1000)


def test_a_plain_request_is_logged_without_its_path(
    start: Callable[..., Proxy],
) -> None:
    proxy = start(reply=b"HTTP/1.1 200 OK\r\n\r\nhi", request=b"body")
    with proxy.connect() as client:
        client.sendall(
            f"POST http://localhost:{proxy.upstream.port}/canary HTTP/1.1\r\n"
            "Content-Length: 4\r\n\r\nbody".encode()
        )
        assert client.recv(65536)
    entry = proxy.closed()
    assert entry["via"] == "http"
    assert entry["sent"] > 4 and entry["received"] == 21
    assert "canary" not in proxy.path.read_text()


def test_a_refused_connection_is_not_logged(start: Callable[..., Proxy]) -> None:
    proxy = start()
    with proxy.connect() as client:
        client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
        assert b" 403 " in client.recv(65536)
    assert proxy.entries() == []


def test_a_request_through_a_token_port_is_told_apart(
    start: Callable[..., Proxy],
) -> None:
    class Git(sandbox_proxy.GitHandler):
        repos = (("example.com", "me/app"),)
        tokens = {("example.com", "me/app"): "Basic secret-token"}

        def open_upstream(self, host: str) -> socket.socket:
            return socket.create_connection(("127.0.0.1", proxy.upstream.port))

    proxy = start(Git, reply=b"HTTP/1.1 200 OK\r\n\r\n", request=b"pack")
    with proxy.connect() as client:
        client.sendall(
            b"POST /example.com/me/app.git/git-receive-pack HTTP/1.1\r\n"
            b"Content-Length: 4\r\n\r\npack"
        )
        assert client.recv(65536).startswith(b"HTTP/1.1 200")
    entry = proxy.closed()
    assert (entry["host"], entry["port"], entry["via"]) == ("example.com", 443, "git")
    assert entry["sent"] > 4
    assert "me/app" not in proxy.path.read_text()
    assert "secret-token" not in proxy.path.read_text()


def test_every_port_names_itself() -> None:
    names = [
        handler.via
        for handler in (
            sandbox_proxy.CredentialHandler,
            sandbox_proxy.GitHandler,
            sandbox_proxy.ApiHandler,
        )
    ]
    assert names == ["agent API", "git", "MCP"]


def test_a_log_that_can_t_be_written_holds_nothing_up(
    start: Callable[..., Proxy],
) -> None:
    proxy = start(reply=b"answer", hold=True)
    with mock.patch.object(sandbox_mcplog.os, "write", side_effect=OSError("full")):
        with tunnel(proxy) as client:
            client.sendall(b"question")
            assert client.recv(65536) == b"answer"
        until(lambda: not proxy.egress.open)
    assert proxy.egress.log.missed == 2
    with tunnel(proxy):
        assert until(proxy.entries)[0]["missed"] == 2


def test_the_proxy_stops_without_the_log() -> None:
    with (
        mock.patch.object(sandbox_proxy.os, "fstat", side_effect=OSError),
        pytest.raises(SystemExit, match="egress log"),
    ):
        sandbox_proxy.egress_log()


# ---- the sandbox's part


def _service(root: Path) -> tuple[cfg.Config, dict[str, Any]]:
    config = cfg.load(root)
    path = generate.write_all(
        config, CLAUDE, dockerfile_text=None, networks=[], git_identity={}
    )
    return config, yaml.safe_load(path.read_text())["services"]["claude"]


def test_a_strict_sandbox_has_the_log_in_the_folder_closed_to_the_agent(
    root: Path,
) -> None:
    config, service = _service(root)
    volumes = {v["target"]: v for v in service["volumes"]}
    log = volumes[generate.EGRESS_LOG_TARGET]
    assert log["source"] == str(egress.folder(config))
    assert stat.S_IMODE(egress.folder(config).stat().st_mode) == 0o700
    assert config.state_dir not in egress.folder(config).parents  # kept by reset
    closed = Path(generate.CREDENTIAL_TARGET).parent
    assert closed in Path(generate.EGRESS_LOG_TARGET).parents


def test_an_open_sandbox_has_no_log(root: Path) -> None:
    edit_config(root, "outbound: strict", "outbound: open")
    config, service = _service(root)
    targets = [v["target"] for v in service["volumes"]]
    assert generate.EGRESS_LOG_TARGET not in targets
    assert not egress.folder(config).exists()


def test_the_entrypoint_makes_the_log_and_fails_closed(tmp_path: Path) -> None:
    text = generate.ENTRYPOINT_SH
    assert "@EGRESS_LOG" not in text
    start = text.index("take_egress_log() {")
    function = text[start : text.index("\n}\n", start) + 3]
    function = function.replace(generate.EGRESS_LOG_TARGET, str(tmp_path / "logs"))
    script = (
        f'set -e\nid() {{ command id "$1"; }}\n{function}\n'
        'take_egress_log\nprintf %s "$egress_log"'
    )

    def run() -> subprocess.CompletedProcess[str]:
        return subprocess.run(["sh", "-c", script], capture_output=True, text=True)

    refused = run()  # no folder to make it in
    assert refused.returncode == 1
    assert "not starting" in refused.stderr
    (tmp_path / "logs").mkdir()
    made = run()
    assert made.returncode == 0, made.stderr
    assert stat.S_IMODE(Path(made.stdout).stat().st_mode) == 0o600


# ---- showing it


def _line(number: int, host: str, sent: int, **more: object) -> dict[str, object]:
    return {
        "time": "2026-12-29T10:00:00Z",
        "id": number,
        "host": host,
        "port": 443,
        "via": "tunnel",
        "sent": sent,
        "received": 10,
        "state": "open",
        **more,
    }


def _session(config: cfg.Config, name: str, *entries: object) -> None:
    egress.prepare(config)
    text = "".join(json.dumps(e) + "\n" for e in entries)
    (egress.folder(config) / name).write_text(text + '{"cut sho')


def test_a_connection_counts_once_by_its_last_line(root: Path) -> None:
    config = cfg.load(root)
    _session(
        config,
        "20261229T100000Z-a",
        _line(1, "github.com", 0),
        _line(2, "pypi.org", 0),
        _line(1, "github.com", 500),
        _line(1, "github.com", 700, state="closed"),
    )
    _session(config, "20261229T110000Z-b", _line(1, "github.com", 5))
    found = [(c.host, c.sent, c.closed) for c in egress.read(config).connections]
    assert found == [
        ("github.com", 700, True),
        ("pypi.org", 0, False),
        ("github.com", 5, False),
    ]


def test_the_totals_put_the_most_sent_first_and_ports_apart(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = cfg.load(root)
    _session(
        config,
        "20261229T100000Z-a",
        _line(1, "pypi.org", 100),
        _line(2, "github.com", 2048),
        _line(3, "github.com", 1024),
        _line(4, "github.com", 300, via="git"),
    )
    assert egresslog.show(config, None, False) == 0
    rows = capsys.readouterr().out.splitlines()[1:4]
    assert [row.split()[:2] for row in rows] == [
        ["github.com", "tunnel"],
        ["github.com", "git"],
        ["pypi.org", "tunnel"],
    ]
    assert "3.0 KiB" in rows[0] and "2.0 KiB" in rows[0]


def test_connections_are_shown_safely(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = cfg.load(root)
    evil = _line(2, "evil\x1b[2J.io", 1)
    _session(config, "20261229T100000Z-a", _line(1, "pypi.org", 1), evil)
    for last, as_json in ((None, False), (1, False), (1, True)):
        egresslog.show(config, last, as_json)
        out = capsys.readouterr().out
        assert "\x1b" not in out and "evil" in out
        assert ("pypi.org" in out) is (last is None)


def test_what_the_log_lacks_is_said(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    edit_config(root, "outbound: strict", "outbound: open")
    config = cfg.load(root)
    _session(
        config,
        "20261229T100000Z-a",
        _line(1, "pypi.org", 1, missed=3),
        {"time": "2026-12-29T10:00:00Z", "note": "the log is full"},
    )
    egresslog.show(config, None, False)
    said = capsys.readouterr().err
    assert "3 line(s) could not be logged" in said
    assert "20261229T100000Z-a is full" in said
    assert "not logged" in said
    assert egresslog.clear(config) == 0
    egresslog.show(config, None, False)
    assert "no connection is logged here" in capsys.readouterr().out


def test_egress_log_shows_totals_unless_asked_for_connections() -> None:
    args = build_parser().parse_args(["egress-log"])
    assert (args.last, args.json, args.clear) == (None, False, False)
    assert build_parser().parse_args(["egress-log", "--last", "0"]).last == 0


def test_allow_warns_that_the_domain_can_receive_anything(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = cfg.load(root)
    domains.change(config, ["example.com"], True, False)
    assert "example.com can now receive anything" in capsys.readouterr().err
    domains.change(config, ["example.com"], False, False)
    assert capsys.readouterr().err == ""
