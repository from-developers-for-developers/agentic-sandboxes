# SPDX-License-Identifier: GPL-3.0-or-later
"""security.mcp_log: what the proxy logs of the agent's MCP calls, what it
masks, and what the settings and `agbox mcp-log` make of it."""

from __future__ import annotations

import gzip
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
from agentic_sandboxes import generate, mcplog, sandbox_mcplog, sandbox_proxy, wizard
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import mcplog as mcplog_cli
from agentic_sandboxes.cli import sandbox
from agentic_sandboxes.cli.parser import build_parser
from tests.helpers import commit, edit_config, project

MASK = sandbox_mcplog.MASK
KNOWN = "known-" + "k" * 12

# ---- scrubbing


@pytest.mark.parametrize(
    "name",
    [
        *("password", "DB_PASSWORD", "userPasswd", "passphrase", "client-secret"),
        *("apiKey", "X-API-Key", "access_key", "privateKey", "credentials"),
        *("Authorization", "Set-Cookie", "token", "access_token", "accessToken"),
        *("APIToken", "auth", "pwd", "pin", "otp", "session", "sessionId"),
    ],
)
def test_values_under_a_sensitive_name_are_masked_whole(name: str) -> None:
    scrub = sandbox_mcplog.Scrubber().value
    for value in ("x", 7, ["a", "b"], {"deep": "x"}):
        assert scrub({"list": [{name: value}]}) == {"list": [{name: MASK}]}


@pytest.mark.parametrize(
    "name", ["max_tokens", "author", "shipping", "authority", "opinion", "project"]
)
def test_names_that_only_look_alike_are_kept(name: str) -> None:
    assert sandbox_mcplog.Scrubber().value({name: "kept"}) == {name: "kept"}


def test_your_names_add_to_the_built_in_ones() -> None:
    scrub = sandbox_mcplog.Scrubber(["customer_id"]).value
    assert scrub({"mainCustomerId": 1, "password": "x", "city": "y"}) == {
        "mainCustomerId": MASK,
        "password": MASK,
        "city": "y",
    }


def test_a_name_beside_its_value_masks_it() -> None:
    scrub = sandbox_mcplog.Scrubber().value
    assert scrub({"name": "DB_PASSWORD", "value": "x"}) == {
        "name": "DB_PASSWORD",
        "value": MASK,
    }
    assert scrub({"name": "CITY", "value": "x"}) == {"name": "CITY", "value": "x"}


def test_json_in_a_text_is_scrubbed_too() -> None:
    inner = json.dumps({"rows": [{"password": "hunter", "n": 1}]})
    text = sandbox_mcplog.Scrubber().value(json.dumps({"text": inner}))
    assert isinstance(text, str)
    assert json.loads(json.loads(text)["text"]) == {
        "rows": [{"password": MASK, "n": 1}]
    }


@pytest.mark.parametrize(
    "secret",
    [
        "ghp_" + "a" * 20,
        "github_pat_" + "a" * 20,
        "sk-ant-oat01-test",
        "AKIA" + "A" * 16,
        "xoxb-" + "1" * 12,
        "eyJ" + "a" * 10 + "." + "b" * 10 + "." + "c" * 10,
        "Bearer " + "a" * 16,
        "-----BEGIN TEST PRIVATE KEY-----\nabc\n-----END TEST PRIVATE KEY-----",
        KNOWN,
    ],
)
def test_known_values_and_formats_are_masked_in_any_text(secret: str) -> None:
    scrub = sandbox_mcplog.Scrubber(secrets=[KNOWN]).value
    assert scrub({"note": f"before {secret} after"}) == {"note": f"before {MASK} after"}
    assert secret not in json.dumps(scrub({secret: 1}))


@pytest.mark.parametrize(
    ("text", "scrubbed"),
    [
        ("https://me:pw@host.example/x", f"https://{MASK}@host.example/x"),
        ("https://h.example/x?token=abc&q=1", f"https://h.example/x?token={MASK}&q=1"),
        ("Cookie: a=b; c=d\nnext", f"Cookie: {MASK}\nnext"),
        ("password = 'two words' ok", f"password = {MASK} ok"),
        ('{"password": "cut sho', f'{{"password": {MASK}'),  # JSON cut short
        ("the password is long", "the password is long"),  # best effort
    ],
)
def test_secrets_named_in_a_text_are_masked(text: str, scrubbed: str) -> None:
    assert sandbox_mcplog.Scrubber().text(text) == scrubbed


def test_scrubbing_a_long_text_takes_no_time_to_speak_of() -> None:
    scrub = sandbox_mcplog.Scrubber().text
    began = time.monotonic()
    for part in ('a="', "x: ", 'password:"', "://", "a-", "eyJaaaaa."):
        scrub(part * (sandbox_mcplog.CAPTURE_LIMIT // len(part)))
    assert time.monotonic() - began < 30  # quadratic: hours


# ---- the proxy's port, with a log


class Server:
    """A web server in place of the MCP servers: answers with `answer`."""

    def __init__(self) -> None:
        self.requests: list[bytes] = []
        self.answer: Callable[[socket.socket], None] = lambda sock: sock.sendall(
            reply({"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})
        )
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                sock, _ = self.listener.accept()
            except OSError:
                return
            with sock:
                self.requests.append(_request(sock))
                self.answer(sock)


def _request(sock: socket.socket) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        data += sock.recv(65536)
    head, _, body = data.partition(b"\r\n\r\n")
    for line in head.lower().split(b"\r\n"):
        if line.startswith(b"content-length:"):
            while len(body) < int(line.split(b":")[1]):
                body += sock.recv(65536)
        elif line == b"transfer-encoding: chunked":
            while not body.endswith(b"0\r\n\r\n"):
                body += sock.recv(65536)
    return head + b"\r\n\r\n" + body


def reply(
    message: object, headers: str = "Content-Type: application/json", status: int = 200
) -> bytes:
    body = message if isinstance(message, bytes) else json.dumps(message).encode()
    return f"HTTP/1.1 {status} X\r\n{headers}\r\n\r\n".encode() + body


class Port:
    """The proxy's API port with a log: `atl` gets a token, `docs` none."""

    def __init__(self, path: Path, level: str) -> None:
        self.path = path
        self.path.touch()
        self.upstream = upstream = Server()
        self.descriptor = os.open(path, os.O_WRONLY | os.O_APPEND)
        self.log = sandbox_mcplog.Log(
            self.descriptor, level, sandbox_mcplog.Scrubber(["iban"], [KNOWN])
        )

        class Handler(sandbox_proxy.ApiHandler):
            apis = {"mcp.example.com": ("Bearer tok-test", ("GET", "POST", "DELETE"))}
            servers = {
                "atl": ("mcp.example.com", "/v1/mcp", True),
                "docs": ("mcp.example.com", "/docs", False),  # the same host
            }
            log = self.log

            def open_upstream(self, host: str) -> socket.socket:
                assert host == "mcp.example.com"
                return socket.create_connection(("127.0.0.1", upstream.port))

        self.server = sandbox_proxy.Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def send(self, request: bytes) -> bytes:
        address = self.server.server_address[:2]
        with socket.create_connection(address, timeout=10) as sock:  # type: ignore[arg-type]
            sock.sendall(request)
            found = b""
            while chunk := sock.recv(65536):
                found += chunk
        return found

    def post(self, message: object, name: str = "atl", path: str = "/v1/mcp") -> bytes:
        body = message if isinstance(message, bytes) else json.dumps(message).encode()
        return self.send(
            f"POST /{name}{path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"Authorization: Bearer mine\r\nAccept-Encoding: br\r\n"
            f"Content-Length: {len(body)}\r\n\r\n".encode()
            + body
        )

    def logged(self, count: int = 1) -> list[dict[str, Any]]:
        """The entries, once `count` are there: written after the answer."""
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            # Whole lines only: the last may still be being written.
            lines = self.path.read_text().split("\n")[:-1]
            if len(lines) >= count:
                return [json.loads(line) for line in lines]
            time.sleep(0.01)
        raise AssertionError("not logged")


@pytest.fixture
def ports(tmp_path: Path) -> Iterator[Callable[[str], Port]]:
    made: list[Port] = []

    def make(level: str) -> Port:
        made.append(Port(tmp_path / f"log{len(made)}", level))
        return made[-1]

    with mock.patch.object(sandbox_proxy, "BLOCKED_LOG", str(tmp_path / "blocked")):
        yield make
        for port in made:
            port.server.shutdown()
            port.server.server_close()
            port.upstream.listener.close()


def call(arguments: object, id_: int = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": id_,
        "method": "tools/call",
        "params": {"name": "create_issue", "arguments": arguments},
    }


def test_short_logs_the_call_and_none_of_its_contents(
    ports: Callable[[str], Port],
) -> None:
    port = ports("short")
    answer = port.post(call({"summary": "Fix login"}))
    assert answer.endswith(b'"result": {"ok": true}}')
    [entry] = port.logged()
    assert entry["server"] == "atl"
    assert (entry["method"], entry["tool"]) == ("tools/call", "create_issue")
    assert (entry["status"], entry["failed"]) == (200, False)
    assert entry["sent"] > 0 and entry["received"] > 0 and entry["ms"] >= 0
    assert set(entry) == {
        *("time", "server", "http", "status", "ms", "sent", "received"),
        *("method", "tool", "failed"),
    }


def test_full_logs_the_contents_scrubbed_and_never_headers_or_urls(
    ports: Callable[[str], Port],
) -> None:
    port = ports("full")
    result = {"content": [{"type": "text", "text": f"token=abc {KNOWN} fine"}]}
    port.upstream.answer = lambda sock: sock.sendall(
        reply({"jsonrpc": "2.0", "id": 1, "result": result})
    )
    port.post(call({"password": "pw", "iban": "I1", "q": "x"}), path="/v1/mcp?key=u1")
    [entry] = port.logged()
    assert entry["arguments"] == {"password": MASK, "iban": MASK, "q": "x"}
    assert entry["result"]["content"][0]["text"] == f"token={MASK} {MASK} fine"
    text = port.path.read_text()
    for left_out in ("u1", "mine", "tok-test", "Authorization", "example.com"):
        assert left_out not in text


def test_a_token_is_added_only_for_a_server_with_auth(
    ports: Callable[[str], Port],
) -> None:
    port = ports("short")
    port.post(call({}))
    port.post(call({}), "docs", "/docs")
    with_auth, without = port.upstream.requests
    assert with_auth.startswith(b"POST /v1/mcp HTTP/1.1\r\n")
    assert b"Authorization: Bearer tok-test" in with_auth
    assert b"Bearer mine" not in with_auth
    assert without.startswith(b"POST /docs HTTP/1.1\r\n")
    assert b"Authorization: Bearer mine" in without  # its own headers
    assert b"tok-test" not in without
    assert b"Host: mcp.example.com\r\n" in without
    assert b"accept-encoding" not in without.lower()  # readable for the log
    assert [e["server"] for e in port.logged(2)] == ["atl", "docs"]


@pytest.mark.parametrize(
    "target",
    [
        "/mcp.example.com/v1/mcp",  # past the log, as without one
        "/other/v1/mcp",
        "/atl/docs",
        "/atl/v1/mcp/more",
        "/atl",
        "//atl/v1/mcp",
        "/atl/v1/../docs",
    ],
)
def test_only_a_named_servers_own_url_goes_through_with_a_log(
    ports: Callable[[str], Port], target: str
) -> None:
    port = ports("short")
    answer = port.send(f"POST {target} HTTP/1.1\r\nContent-Length: 0\r\n\r\n".encode())
    assert answer.startswith(b"HTTP/1.1 403")
    assert port.upstream.requests == []


def test_a_streamed_answer_arrives_as_it_comes_and_its_result_is_logged(
    ports: Callable[[str], Port],
) -> None:
    port = ports("full")
    seen = threading.Event()
    progress = b'data: {"jsonrpc": "2.0", "method": "notifications/progress"}\n\n'
    result = (
        b'event: message\ndata: {"jsonrpc": "2.0", "id": 1,\ndata: "result": 5}\n\n'
    )

    def answer(sock: socket.socket) -> None:
        sock.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n"
            % (len(progress), progress)
        )
        assert seen.wait(10)  # the rest comes only once the first part arrived
        sock.sendall(b"%x\r\n%s\r\n0\r\n\r\n" % (len(result), result))

    port.upstream.answer = answer
    body = json.dumps(call({"q": 1})).encode()
    with socket.create_connection(port.server.server_address[:2], timeout=10) as sock:  # type: ignore[arg-type]
        sock.sendall(
            b"POST /atl/v1/mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
        )
        found = b""
        while b"progress" not in found:
            found += sock.recv(65536)
        seen.set()
        while chunk := sock.recv(65536):
            found += chunk
    assert found.endswith(b"0\r\n\r\n")
    [entry] = port.logged()
    assert (entry["arguments"], entry["result"]) == ({"q": 1}, 5)
    assert entry["sent"] == len(body)


def test_a_compressed_answer_is_read(ports: Callable[[str], Port]) -> None:
    port = ports("full")
    body = gzip.compress(json.dumps({"id": 1, "result": {"token": "x"}}).encode())
    port.upstream.answer = lambda sock: sock.sendall(
        reply(body, "Content-Type: application/json\r\nContent-Encoding: gzip")
    )
    assert port.post(call({})).endswith(body)
    assert port.logged()[0]["result"] == {"token": MASK}


@pytest.mark.parametrize(
    ("body", "why"),
    [
        (b"password=raw-text", "not JSON"),
        (b'{"method": "tools/call", "method": "raw-text"}', "a name given twice"),
        (b"[" * 100_000, "not JSON"),
        (b'"raw-text"', "not MCP messages"),
        (b" " * sandbox_mcplog.CAPTURE_LIMIT + b'{"a": "raw-text"}', "too large"),
    ],
)
def test_what_cant_be_read_is_logged_by_size_alone(
    ports: Callable[[str], Port], body: bytes, why: str
) -> None:
    port = ports("full")
    port.post(body)
    [entry] = port.logged()
    assert entry["note"] == f"request not read: {why}"
    assert entry["sent"] == len(body)
    assert "raw-text" not in port.path.read_text()
    assert "arguments" not in entry


def test_an_answer_that_cant_be_read_leaves_the_call_logged(
    ports: Callable[[str], Port],
) -> None:
    port = ports("full")
    port.upstream.answer = lambda sock: sock.sendall(
        reply(b"raw-text", "Content-Encoding: br")
    )
    port.post(call({"q": 1}))
    [entry] = port.logged()
    assert (entry["tool"], entry["arguments"]) == ("create_issue", {"q": 1})
    assert entry["note"].startswith("reply not read: ")
    assert "raw-text" not in port.path.read_text()


@pytest.mark.parametrize(
    "outcome",
    [{"error": {"code": -1, "message": "no"}}, {"result": {"isError": True}}],
)
def test_a_call_that_failed_says_so(
    ports: Callable[[str], Port], outcome: dict[str, Any]
) -> None:
    port = ports("short")
    port.upstream.answer = lambda sock: sock.sendall(reply({"id": 1, **outcome}))
    port.post(call({}))
    assert port.logged()[0]["failed"] is True


def test_each_message_of_a_batch_is_logged_with_its_own_answer(
    ports: Callable[[str], Port],
) -> None:
    port = ports("full")
    port.upstream.answer = lambda sock: sock.sendall(
        reply([{"id": 2, "result": "two"}, {"id": 1, "result": "one"}])
    )
    port.post([call({}, 1), call({}, 2), {"method": "notifications/x"}])
    entries = port.logged(3)
    assert [e.get("result") for e in entries] == ["one", "two", None]


def test_a_server_that_cant_be_reached_is_logged(ports: Callable[[str], Port]) -> None:
    port = ports("short")
    port.upstream.listener.close()
    with mock.patch.object(
        port.server.RequestHandlerClass, "open_upstream", side_effect=OSError("down")
    ):
        assert port.post(call({})).startswith(b"HTTP/1.1 502")
    [entry] = port.logged()
    assert entry["status"] == 0
    assert "no answer from the server" in entry["note"]


def test_a_tools_name_cant_carry_text_into_the_log(
    ports: Callable[[str], Port],
) -> None:
    port = ports("short")
    message = call({})
    message["params"]["name"] = "a secret sentence"
    port.post(message)
    assert port.logged()[0]["tool"] == "(not a usual name)"


def test_long_contents_are_cut_only_once_scrubbed(
    ports: Callable[[str], Port],
) -> None:
    port = ports("full")
    # The secret lies across the cut.
    padding = "x " * ((sandbox_mcplog.CONTENT_LIMIT - 16) // 2)
    port.post(call({"q": padding + KNOWN + " y" * 100}))
    entry = port.logged()[0]
    assert set(entry["arguments"]) == {"cut", "length"}
    assert "known-" not in json.dumps(entry)


# ---- the log file


def _log(tmp_path: Path) -> tuple[sandbox_mcplog.Log, Path]:
    path = tmp_path / "log"
    descriptor = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    return sandbox_mcplog.Log(descriptor, "full", sandbox_mcplog.Scrubber()), path


def test_a_failed_write_is_counted_and_told_by_the_next_entry(tmp_path: Path) -> None:
    log, path = _log(tmp_path)
    with mock.patch.object(sandbox_mcplog.os, "write", side_effect=OSError("full")):
        log.write([{"time": "t", "n": 1}, {"time": "t", "n": 2}])
    log.write([{"time": "t", "n": 3}])
    log.write([{"time": "t", "n": 4}])
    assert [json.loads(line) for line in path.read_text().splitlines()] == [
        {"time": "t", "n": 3, "missed": 2},
        {"time": "t", "n": 4},
    ]


def test_a_large_log_drops_contents_first_then_ends_saying_so(tmp_path: Path) -> None:
    log, path = _log(tmp_path)
    log.written = sandbox_mcplog.CONTENTS_UNTIL + 1
    log.write([{"time": "t", "arguments": {"a": 1}, "result": 2}])
    log.written = sandbox_mcplog.LOG_LIMIT + 1
    log.write([{"time": "t", "n": 1}, {"time": "t", "n": 2}])
    log.write([{"time": "t", "n": 3}])
    first, last = (json.loads(line) for line in path.read_text().splitlines())
    assert "arguments" not in first and "result" not in first
    assert "left out" in first["contents"]
    assert "the log is full" in last["note"]


# ---- the proxy's setup


def _set_up(tmp_path: Path, text: str) -> tuple[Any, Any]:
    (tmp_path / "setup").write_text(text)
    descriptor = os.open(tmp_path / "log", os.O_CREAT | os.O_WRONLY | os.O_APPEND)
    with (
        mock.patch.object(sandbox_proxy, "MCP_LOG_SETUP", str(tmp_path / "setup")),
        mock.patch.object(sandbox_proxy, "MCP_LOG_DESCRIPTOR", descriptor),
    ):
        return sandbox_proxy.mcp_log(
            "full", {"mcp.example.com": ("Basic dXNlcjpzZWNyZXQtdmFsdWU=", ("POST",))}
        )


def test_the_proxy_masks_the_tokens_it_adds(tmp_path: Path) -> None:
    servers, log = _set_up(
        tmp_path,
        '{"servers": {"a": {"host": "mcp.example.com", "path": "/", "token": true}},'
        ' "mask": [], "secrets": ["other-value"]}',
    )
    assert servers == {"a": ("mcp.example.com", "/", True)}
    text = "dXNlcjpzZWNyZXQtdmFsdWU= secret-value other-value"
    assert log.scrubber.text(text) == f"{MASK} {MASK} {MASK}"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "{}",
        '{"servers": [], "mask": [], "secrets": []}',
        # A server whose token isn't there.
        '{"servers": {"a": {"host": "x.example", "path": "/", "token": true}},'
        ' "mask": [], "secrets": []}',
    ],
)
def test_a_log_that_cant_be_set_up_stops_the_proxy(tmp_path: Path, text: str) -> None:
    with pytest.raises(SystemExit):
        _set_up(tmp_path, text)


# ---- the settings and the files a start writes

SERVERS = """\
mcp:
    claude:
      docs: {type: http, url: "https://docs.example.com/mcp?k=1",
             headers: {X-Api-Key: abcd-test, Accept: a/b}}
      atl: {type: http, url: "https://mcp.example.com/v1", auth: atl}
      old: {type: sse, url: "https://sse.example.com/sse"}
      inner: {type: http, url: "http://api:8000/mcp"}
      local: {command: local-mcp, env: {MODE: info, LICENSE: license-test}}
"""


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = project(tmp_path)
    edit_config(root, "  mcp: {}\n", f"  {SERVERS}")
    edit_config(root, "auth: {}\n", "auth: {atl: {token: stored}}\n")
    return commit(root)


def _with_log(root: Path, value: str) -> cfg.Config:
    edit_config(root, "mcp_log: off", f"mcp_log: {value}")
    return cfg.load(root)


def _write(config: cfg.Config) -> tuple[dict[str, Any], dict[str, Any]]:
    path = generate.write_all(
        config,
        CLAUDE,
        dockerfile_text=None,
        networks=[],
        git_identity={},
        api_tokens=["user:tok-test"],
    )
    managed = config.state_dir / "managed" / "claude" / "managed-mcp.json"
    return (
        yaml.safe_load(path.read_text())["services"]["claude"],
        json.loads(managed.read_text())["mcpServers"],
    )


def test_the_log_is_off_unless_asked_for(root: Path) -> None:
    config = cfg.load(root)
    assert (config.mcp_log, config.mcp_log_mask) == ("off", [])
    assert mcplog.warnings(config, "claude") == []
    service, servers = _write(config)
    assert "AGBOX_MCP_LOG" not in service["environment"]
    assert generate.MCP_LOG_TARGET not in [v["target"] for v in service["volumes"]]
    assert servers["docs"]["url"] == "https://docs.example.com/mcp?k=1"
    assert not mcplog.folder(config).exists()


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ("mcp_log: on", "must be one of: off, short, full"),
        ("mcp_log: all", "must be one of: off, short, full"),
        ("mcp_log: off\n  mcp_log_mask: ['--']", "is not a parameter name"),
    ],
)
def test_malformed_log_settings_are_refused(
    root: Path, line: str, message: str
) -> None:
    edit_config(root, "  mcp_log_mask: []\n", "")
    edit_config(root, "mcp_log: off", line)
    with pytest.raises(cfg.ConfigError, match=message):
        cfg.load(root)


def test_logged_servers_go_through_the_proxy_by_name(root: Path) -> None:
    config = _with_log(root, "full")
    service, servers = _write(config)
    port = f"http://127.0.0.1:{cfg.API_PORT}"
    assert servers["docs"]["url"] == f"{port}/docs/mcp?k=1"
    assert servers["docs"]["headers"]["X-Api-Key"] == "abcd-test"
    assert servers["atl"] == {"type": "http", "url": f"{port}/atl/v1"}
    assert servers["old"]["url"] == "https://sse.example.com/sse"
    assert servers["inner"]["url"] == "http://api:8000/mcp"
    assert service["environment"]["AGBOX_MCP_LOG"] == "full"
    volumes = {v["target"]: v for v in service["volumes"]}
    log = volumes[generate.MCP_LOG_TARGET]
    assert log["source"] == str(mcplog.folder(config))
    assert "read_only" not in log
    # In the folder the entrypoint closes to all but root.
    closed = Path(generate.CREDENTIAL_TARGET).parent
    assert closed in Path(generate.MCP_LOG_TARGET).parents
    setup = generate.mcp_log_setup_file(config)
    assert stat.S_IMODE(setup.stat().st_mode) == 0o600
    assert json.loads(setup.read_text()) == {
        "servers": {
            "docs": {"host": "docs.example.com", "path": "/mcp", "token": False},
            "atl": {"host": "mcp.example.com", "path": "/v1", "token": True},
        },
        "mask": [],
        # Not `info` or `a/b`: masking those would hide ordinary words.
        "secrets": ["abcd-test", "license-test"],
    }


def test_a_start_says_which_servers_are_not_logged(root: Path) -> None:
    config = _with_log(root, "short")
    said = "\n".join(mcplog.warnings(config, "claude"))
    for name in ("old", "inner", "local"):
        assert f"the calls to {name} are not logged" in said
    assert "docs" not in said and "atl" not in said
    config.agent_mcp = {}
    assert "no MCP call is logged" in mcplog.warnings(config, "claude")[0]


def test_init_again_keeps_the_log_settings(root: Path) -> None:
    edit_config(root, "mcp_log_mask: []", "mcp_log_mask: [iban]")
    config = _with_log(root, "short")
    text = wizard.texts(wizard.current(config))[cfg.CONFIG_NAME]
    assert text is not None
    assert "  mcp_log: short\n" in text
    assert "  mcp_log_mask: [iban]\n" in text


def test_the_copy_for_the_proxy_goes_with_the_tokens(root: Path) -> None:
    config = _with_log(root, "short")
    _write(config)
    with mock.patch.object(sandbox.docker, "running_containers", return_value=[]):
        sandbox.drop_token(config, CLAUDE)
    assert not generate.mcp_log_setup_file(config).exists()


def test_the_entrypoint_makes_the_log_and_fails_closed(tmp_path: Path) -> None:
    text = generate.ENTRYPOINT_SH
    assert "@MCP_LOG" not in text
    start = text.index("take_mcp_log() {")
    function = text[start : text.index("\n}\n", start) + 3]
    for target, stand_in in (
        (generate.MCP_LOG_SETUP_TARGET, "setup.json"),
        (generate.MCP_LOG_TARGET, "logs"),
        ("/run/agbox-proxy", "proxy"),
    ):
        function = function.replace(f'"{target}"', f'"{tmp_path / stand_in}"')
        function = function.replace(f"{target}/", f"{tmp_path / stand_in}/")
    (tmp_path / "proxy").mkdir()
    script = (
        f'set -e\nid() {{ command id "$1"; }}\n{function}\n'
        'take_mcp_log\nprintf %s "$mcp_log"'
    )

    def run() -> subprocess.CompletedProcess[str]:
        return subprocess.run(["sh", "-c", script], capture_output=True, text=True)

    assert run().returncode == 1  # no settings
    (tmp_path / "setup.json").write_text("{}")
    refused = run()  # no folder to make it in
    assert refused.returncode == 1
    assert "not starting" in refused.stderr
    (tmp_path / "logs").mkdir()
    made = run()
    assert made.returncode == 0, made.stderr
    log = Path(made.stdout)
    assert log.parent == tmp_path / "logs"
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


def test_the_module_is_in_the_image_beside_the_proxy(root: Path) -> None:
    config = cfg.load(root)
    text, recipe = generate.dockerfile(config, CLAUDE, "debian:bookworm-slim")
    assert "COPY mcplog.py /usr/local/bin/agbox_mcplog.py" in text
    with mock.patch.object(generate, "MCPLOG_PY", "changed"):
        changed = generate.dockerfile(config, CLAUDE, "debian:bookworm-slim")[1]
    assert changed != recipe


def test_the_proxy_runs_as_a_script_beside_the_module(tmp_path: Path) -> None:
    (tmp_path / "agbox-proxy").write_text(generate.PROXY_PY)
    (tmp_path / "agbox_mcplog.py").write_text(generate.MCPLOG_PY)
    (tmp_path / "agbox_inject.py").write_text(generate.INJECT_PY)
    (tmp_path / "agbox_imap.py").write_text(generate.IMAP_PY)
    result = subprocess.run(
        ["python3", str(tmp_path / "agbox-proxy")],
        capture_output=True,
        text=True,
        cwd=tmp_path,
    )
    assert "agbox-proxy serve" in result.stderr  # its usage


# ---- keeping and showing it


def _session(config: cfg.Config, name: str, *entries: object) -> Path:
    mcplog.prepare(config)
    path = mcplog.folder(config) / name
    path.write_text("".join(json.dumps(e) + "\n" for e in entries))
    return path


def test_old_and_excess_logs_go_at_a_start(root: Path) -> None:
    config = cfg.load(root)
    old = _session(config, "20260101T000000Z-a", {})
    month_ago = time.time() - (mcplog.KEPT_DAYS + 1) * 24 * 3600
    os.utime(old, (month_ago, month_ago))
    large = _session(config, "20260102T000000Z-b", {"n": 1})
    new = _session(config, "20260103T000000Z-c", {"n": 2})
    with mock.patch.object(mcplog, "KEPT_BYTES", new.stat().st_size):
        mcplog.prepare(config)
    assert not old.exists() and not large.exists() and new.exists()
    assert stat.S_IMODE(mcplog.folder(config).stat().st_mode) == 0o700


def test_mcp_log_shows_the_calls_safely(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = cfg.load(root)
    base = {"time": "2026-12-28T10:00:00.000Z", "status": 200, "ms": 5}
    first = {**base, "server": "docs", "method": "initialize"}
    evil = {**base, "server": "atl", "tool": "x\x1b[2J", "result": "\x1b[2J"}
    path = _session(config, "20260101T000000Z-a", first, evil)
    with path.open("a") as log:
        log.write('{"cut sho')
    assert mcplog_cli.show(config, None, 0, False) == 0
    out = capsys.readouterr().out
    assert "docs  initialize  200  5 ms" in out
    assert "\x1b" not in out
    mcplog_cli.show(config, None, 1, True)
    assert json.loads(capsys.readouterr().out) == evil
    mcplog_cli.show(config, "docs", 50, False)
    assert "atl" not in capsys.readouterr().out
    assert mcplog_cli.clear(config) == 0
    assert mcplog.files(config) == []
    capsys.readouterr()
    mcplog_cli.show(config, None, 50, False)
    assert "`security.mcp_log: short`" in capsys.readouterr().out


def test_mcp_log_takes_a_count_of_calls() -> None:
    args = build_parser().parse_args(["mcp-log", "--last", "0", "--server", "a"])
    assert (args.last, args.server, args.json, args.clear) == (0, "a", False, False)
    with pytest.raises(SystemExit):
        build_parser().parse_args(["mcp-log", "--last", "-1"])
