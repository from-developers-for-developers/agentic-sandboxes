# SPDX-License-Identifier: GPL-3.0-or-later
"""security.api_tokens: the settings, what the sandbox gets, the certificate,
and the proxy adding a token to a tool's own HTTPS requests."""

from __future__ import annotations

import json
import shutil
import socket
import ssl
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import access, auth, generate, gitrepos, outbound, sandbox_proxy
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import sandbox
from agentic_sandboxes.errors import AgboxError
from tests.helpers import commit, edit_config, project

AUTH = "auth:\n  gh:\n    token: stored\n  gl:\n    token: stored\n"
HOST = "api.github.com"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = project(tmp_path)
    edit_config(root, "auth: {}\n", AUTH)
    return commit(root)


def give(root: Path, entries: str) -> cfg.Config:
    """The settings with these entries (YAML flow) under api_tokens."""
    edit_config(root, "  api_tokens: {}\n", f"  api_tokens: {entries}\n")
    return cfg.load(root)


# ---- settings


def test_an_entry_and_its_defaults(root: Path) -> None:
    config = give(
        root,
        "{api.github.com: {auth: gh}, gitlab.com: {auth: gl, header: PRIVATE-TOKEN,"
        " methods: [GET], paths: [/api/v4/projects/7/], env: [GITLAB_TOKEN]}}",
    )
    assert config.tools == {
        HOST: cfg.ToolAccess(HOST, "gh", env=("GH_TOKEN",)),
        "gitlab.com": cfg.ToolAccess(
            "gitlab.com",
            "gl",
            header="PRIVATE-TOKEN",
            methods=("GET",),
            paths=("/api/v4/projects/7",),
            env=("GITLAB_TOKEN",),
        ),
    }
    assert config.tool_environment["GH_TOKEN"] == cfg.TOOL_PLACEHOLDER
    assert config.tool_environment["GITLAB_TOKEN"] == cfg.TOOL_PLACEHOLDER


def test_the_token_goes_in_the_header_asked_for() -> None:
    assert (
        cfg.ToolAccess(HOST, "gh").header_line("u:tok") == "Authorization: Bearer tok"
    )
    assert (
        cfg.ToolAccess(HOST, "gh", send="basic").header_line("u:tok")
        == "Authorization: Basic dTp0b2s="
    )
    assert (
        cfg.ToolAccess(HOST, "gh", header="PRIVATE-TOKEN").header_line("u:tok")
        == "PRIVATE-TOKEN: tok"
    )


def test_your_own_entries_win_and_switch_off(root: Path) -> None:
    give(root, "{api.github.com: {auth: gh}, gitlab.com: {auth: gl}}")
    (root / cfg.OVERRIDE_NAME).write_text(
        "security:\n  api_tokens:\n    api.github.com: {auth: gl, methods: [GET]}\n"
        "    gitlab.com: null\n"
    )
    config = cfg.load(root)
    assert list(config.tools) == [HOST]
    assert (config.tools[HOST].auth, config.tools[HOST].methods) == ("gl", ("GET",))


@pytest.mark.parametrize(
    ("entries", "message"),
    [
        ("[api.github.com]", "must map host names"),
        ("{'*.github.com': {auth: gh}}", "name one host"),
        ("{'api.github.com:8443': {auth: gh}}", "name one host"),
        ("{'https://api.github.com': {auth: gh}}", "name one host"),
        ("{localhost: {auth: gh}}", "name one host"),
        ("{10.0.0.1: {auth: gh}}", "name one host"),
        ("{api.anthropic.com: {auth: gh}}", "the agent's own API"),
        ("{api.github.com: null}", "give it a token"),
        ("{api.github.com: gh}", "give it a token"),
        ("{api.github.com: {}}", "the name of a token"),
        ("{api.github.com: {auth: nobody}}", "which `auth` doesn't name"),
        ("{api.github.com: {auth: gh, method: [GET]}}", "unknown key"),
        ("{api.github.com: {auth: gh, send: digest}}", "send:"),
        ("{api.github.com: {auth: gh, send: basic, header: X-Key}}", "header:"),
        ("{api.github.com: {auth: gh, header: Host}}", "header:"),
        ("{api.github.com: {auth: gh, header: 'X: y'}}", "header:"),
        ("{api.github.com: {auth: gh, methods: [TRACE]}}", "methods:"),
        ("{api.github.com: {auth: gh, methods: []}}", "methods:"),
        ("{api.github.com: {auth: gh, methods: GET}}", "a list of texts"),
        ("{api.github.com: {auth: gh, paths: []}}", "paths:"),
        ("{api.github.com: {auth: gh, paths: [repos]}}", "paths:"),
        ("{api.github.com: {auth: gh, paths: [/a/%2e%2e/b]}}", "paths:"),
        ("{api.github.com: {auth: gh, env: [HTTPS_PROXY]}}", "is refused"),
        ("{api.github.com: {auth: gh, env: [NODE_EXTRA_CA_CERTS]}}", "is refused"),
    ],
)
def test_anything_else_is_refused(root: Path, entries: str, message: str) -> None:
    with pytest.raises(cfg.ConfigError, match=message):
        give(root, entries)


def test_an_mcp_servers_host_is_refused_so_its_log_stays_whole(root: Path) -> None:
    edit_config(
        root,
        "  mcp: {}\n",
        "  mcp: {claude: {gh: {type: http, url: 'https://API.github.com/mcp'}}}\n",
    )
    with pytest.raises(cfg.ConfigError, match="give the server its token"):
        give(root, "{api.github.com: {auth: gh}}")


def test_a_variable_agbox_sets_for_it_is_refused_in_agent_env(root: Path) -> None:
    edit_config(root, "  env: {}\n", "  env: {GH_TOKEN: x}\n")
    with pytest.raises(cfg.ConfigError, match="GH_TOKEN"):
        give(root, "{api.github.com: {auth: gh}}")


def test_the_settings_are_written_back_as_they_were(root: Path) -> None:
    entry = {HOST: {"auth": "gh", "methods": ["GET"]}}
    shared = cfg.render(["claude"], auth={"gh": {"token": "stored"}}, api_tokens=entry)
    assert yaml.safe_load(shared)["security"]["api_tokens"] == entry
    for own in (True, False):
        text = cfg.render_local(api_tokens=entry, own=own)
        assert cfg.local_kept(text, root / cfg.OVERRIDE_NAME) == {"api_tokens": entry}
    text = cfg.render_local(api_tokens=entry, auth={"gh": {"token": "stored"}})
    assert cfg.local_used_auth(text, root / cfg.OVERRIDE_NAME, {}, entry) == {
        "gh": {"token": "stored"}
    }


# ---- the start


def test_a_token_is_read_only_where_the_proxy_can_add_it(root: Path) -> None:
    config = give(root, "{api.github.com: {auth: gh}}")
    with mock.patch.object(auth, "token", return_value="x:tok-test") as token:
        with (
            mock.patch.object(outbound, "reaches", return_value=False),
            pytest.raises(AgboxError, match=r"agbox allow api\.github\.com"),
        ):
            sandbox._tool_tokens(config, [])
        config.outbound = "open"
        with pytest.raises(AgboxError, match="needs `outbound: strict`"):
            sandbox._tool_tokens(config, [])
        token.assert_not_called()
        config.outbound = "strict"
        with mock.patch.object(outbound, "reaches", return_value=True):
            assert sandbox._tool_tokens(config, []) == ["x:tok-test"]


def test_no_user_name_is_asked_for_a_token_sent_alone(root: Path) -> None:
    config = give(
        root, "{api.github.com: {auth: gh}, a.example.com: {auth: gl, send: basic}}"
    )
    assert auth.token_alone(config, "gh", [])
    assert not auth.token_alone(config, "gl", [])
    assert auth.how_to_get(config, "gh") == auth.TOOL_HOW_TO_GET


def test_the_sandbox_gets_placeholders_and_the_proxy_the_token(root: Path) -> None:
    config = give(root, "{api.github.com: {auth: gh, methods: [GET]}}")
    path = generate.write_all(
        config,
        CLAUDE,
        dockerfile_text=None,
        networks=[],
        git_identity={},
        git=access.Setup(github="me/app"),
        tool_tokens=["x:tok-test"],
    )
    service = yaml.safe_load(path.read_text())["services"]["claude"]
    environment = service["environment"]
    assert environment["AGBOX_TOOL_HOSTS"] == HOST
    assert environment["GH_TOKEN"] == cfg.TOOL_PLACEHOLDER
    assert environment["GH_REPO"] == "me/app"
    assert environment["SSL_CERT_FILE"] == cfg.CA_BUNDLE
    assert "tok-test" not in path.read_text()
    file = generate.tools_file(config)
    assert file.stat().st_mode & 0o777 == 0o600
    assert json.loads(file.read_text()) == {
        HOST: {
            "header": "Authorization: Bearer tok-test",
            "methods": ["GET"],
            "paths": [],
        }
    }
    assert {
        "type": "bind",
        "source": str(file),
        "target": generate.TOOLS_TARGET,
        "read_only": True,
    } in service["volumes"]
    with mock.patch.object(sandbox.docker, "running_containers", return_value=[]):
        sandbox.drop_token(config, CLAUDE)
    assert not file.exists()


def test_without_it_nothing_changes(root: Path) -> None:
    config = cfg.load(root)
    path = generate.write_all(
        config, CLAUDE, None, [], {}, git=access.Setup(github="me/app")
    )
    environment = yaml.safe_load(path.read_text())["services"]["claude"]["environment"]
    names = {"AGBOX_TOOL_HOSTS", "GH_REPO", *cfg.TOOL_CA_ENV}
    assert not names & set(environment)


@pytest.mark.parametrize(
    ("urls", "github"),
    [
        (["https://github.com/me/app.git"], "me/app"),
        (["https://github.com/me/app.git", "https://github.com/you/app.git"], None),
        (["https://gitlab.com/me/app.git"], None),
    ],
)
def test_gh_is_told_the_one_repository_agbox_rewrites(
    root: Path, urls: list[str], github: str | None
) -> None:
    config = cfg.load(root)
    config.git_access = {"r0": "gh"}
    remotes = [gitrepos.remote(f"r{n}", url) for n, url in enumerate(urls)]
    assert access.plan(config, remotes, lambda _: "x:t").github == github
    config.git_access = {}  # not rewritten: gh reads it by itself
    assert access.plan(config, remotes, lambda _: "x:t").github is None


# ---- the certificate and the proxy


@pytest.fixture(scope="module")
def certificates(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if shutil.which("openssl") is None:
        pytest.skip("no openssl")
    folder = tmp_path_factory.mktemp("certificates")
    script = folder / "certificate.sh"
    script.write_text(generate.CERTIFICATE_SH)
    out = folder / "out"
    out.mkdir()
    subprocess.run(["sh", str(script), str(out), HOST, "b.example.com"], check=True)
    return out


def test_the_authority_can_sign_nothing_more(certificates: Path) -> None:
    # Its key is gone; only the server's is left, for the proxy alone.
    assert sorted(p.name for p in certificates.iterdir()) == [
        "ca.crt",
        "server.crt",
        "server.key",
    ]
    assert (certificates / "server.key").stat().st_mode & 0o777 == 0o600
    shown = subprocess.run(
        ["openssl", "x509", "-in", str(certificates / "ca.crt"), "-noout", "-text"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "CA:TRUE, pathlen:0" in shown
    assert f"DNS:{HOST}" in shown.partition("Name Constraints: critical")[2]


class Upstream:
    """Stands in for the API: records each request, answers with a cookie."""

    def __init__(self) -> None:
        self.requests: list[str] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            conn, _ = self.sock.accept()
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(65536)
            self.requests.append(data.decode())
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nSet-Cookie: session=1\r\nX-Kept: 1\r\n"
                b"Content-Length: 2\r\n\r\nok"
            )
            conn.close()


@pytest.fixture
def proxy(tmp_path: Path, certificates: Path) -> Iterator[tuple[int, Upstream]]:
    listed = tmp_path / "domains"
    listed.write_text("github.com\nb.example.com\n")
    upstream = Upstream()
    tools = {
        HOST: sandbox_proxy.Tool(
            HOST, "Authorization: Bearer real", ["GET", "POST"], []
        ),
        "b.example.com": sandbox_proxy.Tool(
            "b.example.com", "PRIVATE-TOKEN: real", ["GET"], ["/api/projects/me%2Fapp"]
        ),
    }

    def connect(_: object, __: str) -> socket.socket:
        return socket.create_connection(upstream.sock.getsockname())

    rules = sandbox_proxy.Rules(str(listed))
    handler = sandbox_proxy.ToolHandler
    with (
        mock.patch.multiple(
            sandbox_proxy,
            BLOCKED_LOG=str(tmp_path / "blocked"),
            TOOLS_CERTIFICATE=str(certificates / "server.crt"),
            TOOLS_KEY=str(certificates / "server.key"),
        ),
        mock.patch.object(sandbox_proxy.Handler, "rules", rules, create=True),
        mock.patch.multiple(handler, tools=tools, strict=True, open_upstream=connect),
        mock.patch.object(
            handler, "certificate", sandbox_proxy.tools_certificate(), create=True
        ),
    ):
        server = sandbox_proxy.Server(("127.0.0.1", 0), sandbox_proxy.Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server.server_address[1], upstream
        server.shutdown()
        server.server_close()


def call(
    port: int, certificates: Path, request: str, host: str = HOST, sni: str = ""
) -> str:
    """One request as a tool makes it, trusting the sandbox's authority alone."""
    context = ssl.create_default_context(cafile=str(certificates / "ca.crt"))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(f"CONNECT {host}:443 HTTP/1.1\r\n\r\n".encode())
        assert sock.recv(4096).startswith(b"HTTP/1.1 200")
        with context.wrap_socket(sock, server_hostname=sni or host) as tls:
            tls.sendall(request.encode())
            answer = b""
            while chunk := tls.recv(65536):
                answer += chunk
    return answer.decode()


def test_a_tools_request_gets_the_token_and_nothing_else_of_its_own(
    proxy: tuple[int, Upstream], certificates: Path
) -> None:
    port, upstream = proxy
    answer = call(
        port,
        certificates,
        "POST /user?q=1 HTTP/1.1\r\nHost: evil.example\r\n"
        "Authorization: token placeholder\r\nCookie: a=b\r\n"
        "X-HTTP-Method-Override: DELETE\r\nContent-Length: 0\r\n\r\n",
    )
    assert answer.startswith("HTTP/1.1 200")
    assert answer.endswith("ok")
    # A session's cookie would be a credential to take elsewhere.
    assert "Set-Cookie" not in answer
    assert "X-Kept: 1" in answer
    [sent] = upstream.requests
    assert sent.startswith("POST /user?q=1 HTTP/1.1\r\n")
    assert f"\r\nHost: {HOST}\r\n" in sent
    assert "\r\nAuthorization: Bearer real\r\n" in sent
    for gone in ("placeholder", "evil.example", "Cookie", "Override"):
        assert gone not in sent


@pytest.mark.parametrize(
    ("host", "path", "given"),
    [
        (HOST, "/graphql", True),
        # Git's own requests: its token is git.access's to give.
        (HOST, "/me/app.git/info/refs?service=git-receive-pack", False),
        (HOST, "/me/app.git//Info/%72efs", False),
        (HOST, "/me/app.git/info/lfs/objects/batch", False),
        (HOST, "/me/app.git/git%2Dreceive-pack/", False),
        (HOST, "/me/app.git/git-receive-p%2561ck", False),
        (HOST, "/me/app.git/info\\refs", False),
        (HOST, "/me/app.git/info/refs;x", False),
        (HOST, "/me/app.git/info/refs#x", False),
        (HOST, "/me/app.git/info/refs%23x", False),
        # `paths`, compared unescaped, a whole segment at a time.
        ("b.example.com", "/api/projects/me%2Fapp", True),
        ("b.example.com", "/api/projects/me%2fapp/issues", True),
        ("b.example.com", "/api/projects/me%2Fapp-docs", False),
        ("b.example.com", "/api/user", False),
    ],
)
def test_which_requests_get_the_token(
    proxy: tuple[int, Upstream], certificates: Path, host: str, path: str, given: bool
) -> None:
    port, upstream = proxy
    call(port, certificates, f"GET {path} HTTP/1.1\r\n\r\n", host)
    [sent] = upstream.requests
    assert ("real" in sent) is given


@pytest.mark.parametrize(
    ("line", "status"),
    [
        ("DELETE /user", 405),  # not one of its methods
        ("TRACE /user", 405),
        ("GET https://evil.example/user", 403),
        ("GET /a/../user", 403),
        ("GET /a/%252e%252e/user", 403),
        ("GET /a%2f..%2fuser", 403),
        ("GET /a/..;x/user", 403),
        ("GET /a/..%23x/user", 403),
        ("GET /a\\..\\user", 403),
    ],
)
def test_what_could_lead_elsewhere_is_refused(
    proxy: tuple[int, Upstream], certificates: Path, line: str, status: int
) -> None:
    port, upstream = proxy
    # A body nobody reads must not cost the client the answer.
    answer = call(
        port,
        certificates,
        f"{line} HTTP/1.1\r\nContent-Length: 200000\r\n\r\n" + "x" * 200000,
    )
    assert answer.startswith(f"HTTP/1.1 {status}")
    assert upstream.requests == []


def test_a_handshake_for_another_site_is_not_answered(
    proxy: tuple[int, Upstream], certificates: Path
) -> None:
    port, upstream = proxy
    with pytest.raises(OSError):
        call(port, certificates, "GET / HTTP/1.1\r\n\r\n", sni="b.example.com")
    assert upstream.requests == []


def test_missing_tokens_or_certificate_stop_the_proxy(tmp_path: Path) -> None:
    setup = tmp_path / "tools.json"
    with mock.patch.object(sandbox_proxy, "TOOLS_SETUP", str(setup)):
        with pytest.raises(SystemExit):
            sandbox_proxy.tools([HOST])
        entry = {"header": "Authorization: ", "methods": ["GET"], "paths": []}
        setup.write_text(json.dumps({HOST: entry}))
        with pytest.raises(SystemExit):
            sandbox_proxy.tools([HOST])  # an empty token
        entry["header"] = "Authorization: Bearer t"
        setup.write_text(json.dumps({HOST: entry}))
        assert list(sandbox_proxy.tools([HOST])) == [HOST]
        with pytest.raises(SystemExit):
            sandbox_proxy.tools([HOST, "b.example.com"])
    with (
        mock.patch.object(sandbox_proxy, "TOOLS_CERTIFICATE", str(tmp_path / "no")),
        pytest.raises(SystemExit),
    ):
        sandbox_proxy.tools_certificate()
