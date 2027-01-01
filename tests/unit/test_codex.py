# SPDX-License-Identifier: GPL-3.0-or-later
"""Codex: its login stays on this machine, renewed there, and the proxy adds
it to the calls Codex needs alone."""

from __future__ import annotations

import base64
import dataclasses
import io
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import (
    agentversion,
    chatgptlogin,
    credentials,
    docker,
    generate,
    loginkeeper,
    outbound,
    sandbox_proxy,
    selfanalysis,
    tomltext,
)
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.agents.codex import CODEX
from agentic_sandboxes.cli import sandbox, ssh, sshconnect, token
from agentic_sandboxes.errors import AgboxError
from tests.helpers import commit, edit_config, project

HOST = "chatgpt.com"
RESPONSES = "/backend-api/codex/responses"
API_KEY = "sk-test-made-up"


def _part(data: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def jwt(name: str, **claims: Any) -> str:
    return f"{_part({'alg': 'none'})}.{_part(claims)}.{name}"


def access(name: str, life: int) -> str:
    return jwt(name, exp=int(time.time()) + life)


def auth_file(life: int = 7200) -> str:
    """What `codex login` leaves, made up."""
    account = {
        "chatgpt_account_id": "acct-test",
        "chatgpt_user_id": "user-test",
        "chatgpt_plan_type": "plus",
    }
    return json.dumps(
        {
            "auth_mode": "chatgpt",
            "tokens": {
                "id_token": jwt("idsecret", **{chatgptlogin.CLAIMS: account}),
                "access_token": access("accesssecret", life),
                "refresh_token": "refreshsecret",
                "account_id": "acct-test",
            },
        }
    )


def login(life: int = 7200) -> str:
    return chatgptlogin.from_auth_file(auth_file(life)).text()


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = commit(project(tmp_path))
    edit_config(root, "use: [claude]", "use: [codex]")
    return root


def compose(
    config: cfg.Config, secret: str | None
) -> tuple[dict[str, str], dict[str, str]]:
    """The sandbox's environment and its mounts, target -> source."""
    path = generate.write_all(config, CODEX, None, [], {}, token=secret)
    service = yaml.safe_load(path.read_text())["services"]["codex"]
    mounts = {v["target"]: v["source"] for v in service["volumes"]}
    return service["environment"], mounts


# ---- the login


def test_the_login_is_stored_as_one_token_of_its_kind() -> None:
    text = login()
    assert credentials.checked(text) == text
    assert CODEX.credential is not None
    kind = CODEX.credential.kind_of(text)
    assert kind is not None and kind.login
    found = chatgptlogin.parse(text)
    assert (found.account, found.user, found.plan) == ("acct-test", "user-test", "plus")
    assert 7100 < found.left() <= 7200


@pytest.mark.parametrize(
    "text", ["", "{}", '{"tokens": null}', '{"auth_mode":"apikey"}', "[]"]
)
def test_a_sign_in_without_a_login_is_refused(text: str) -> None:
    with pytest.raises(AgboxError, match="nothing was stored"):
        chatgptlogin.from_auth_file(text)


def test_an_account_that_could_add_a_header_is_refused() -> None:
    data = json.loads(auth_file())
    data["tokens"]["account_id"] = "a\r\nX-Other: b"
    with pytest.raises(AgboxError, match="unexpected"):
        chatgptlogin.from_auth_file(json.dumps(data))


def test_the_agent_and_the_proxy_get_only_their_part(root: Path) -> None:
    config = cfg.load(root)
    environment, mounts = compose(config, login())
    assert environment["AGBOX_CREDENTIAL_HOST"] == HOST
    assert environment["AGBOX_CREDENTIAL_OPENED"] == "1"
    assert "AGBOX_STORED_LOGIN" not in environment
    proxys = Path(mounts[generate.CREDENTIAL_TARGET]).read_text()
    assert "accesssecret" in proxys
    assert "ChatGPT-Account-Id: acct-test\n" in proxys
    agents = Path(mounts["/home/agent/.codex/auth.json"]).read_text()
    assert json.loads(agents)["tokens"]["account_id"] == "acct-test"
    assert "accesssecret" not in agents + str(environment)
    # What renews the login is in no file of the sandbox's.
    for path in config.state_dir.rglob("*"):
        if path.is_file():
            assert b"refreshsecret" not in path.read_bytes(), path
            assert b"idsecret" not in path.read_bytes(), path


def test_the_stand_in_never_looks_due_for_renewal() -> None:
    assert CODEX.credential is not None
    text = chatgptlogin.standin(CODEX.credential.kinds[0], login(60))
    stand_in = json.loads(text)["tokens"]["access_token"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(stand_in + "=="))
    assert claims["exp"] > time.time() + 365 * 24 * 3600


def test_an_api_key_goes_to_its_own_host(root: Path) -> None:
    environment, mounts = compose(cfg.load(root), API_KEY)
    assert environment["AGBOX_CREDENTIAL_HOST"] == "api.openai.com"
    assert "POST:/v1/responses" in environment["AGBOX_CREDENTIAL_PATHS"].split()
    assert Path(mounts[generate.CREDENTIAL_TARGET]).read_text() == API_KEY + "\n"
    stand_in = json.loads(Path(mounts["/home/agent/.codex/auth.json"]).read_text())
    assert stand_in["auth_mode"] == "apikey"
    assert stand_in["OPENAI_API_KEY"] != API_KEY


def test_open_outbound_sends_https_alone_through_the_proxy(root: Path) -> None:
    config = cfg.load(root)
    config.outbound = "open"
    environment, _ = compose(config, login())
    assert environment["HTTPS_PROXY"] == "http://127.0.0.1:3128"
    assert "HTTP_PROXY" not in environment


# ---- renewing it


class Answers:
    """Stands in for OpenAI's token endpoint."""

    def __init__(self, status: int = 200) -> None:
        self.status = status
        self.asked: list[dict[str, str]] = []

    def __call__(self, request: urllib.request.Request, timeout: int) -> io.BytesIO:
        assert isinstance(request.data, bytes)
        assert request.full_url == chatgptlogin.REFRESH_URL
        self.asked.append(json.loads(request.data))
        time.sleep(0.05)
        if self.status != 200:
            raise urllib.error.HTTPError("", self.status, "refreshsecret", {}, None)  # type: ignore[arg-type]
        new = {"access_token": access("newaccess", 7200), "refresh_token": "second"}
        return io.BytesIO(json.dumps(new).encode())


@pytest.fixture
def openai(monkeypatch: pytest.MonkeyPatch) -> Answers:
    answers = Answers()
    monkeypatch.setattr(urllib.request, "urlopen", answers)
    return answers


def test_a_login_with_time_left_is_not_renewed(openai: Answers) -> None:
    credentials.store("codex", login())
    assert chatgptlogin.current("codex") == credentials.load("codex")
    assert openai.asked == []


def test_two_at_once_renew_it_once(openai: Answers) -> None:
    credentials.store("codex", login(60))
    threads = [
        threading.Thread(target=chatgptlogin.current, args=("codex",)) for _ in range(3)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    [asked] = openai.asked
    assert (asked["grant_type"], asked["refresh_token"]) == (
        "refresh_token",
        "refreshsecret",
    )
    stored = chatgptlogin.parse(credentials.load("codex") or "")
    assert (stored.refresh, stored.account) == ("second", "acct-test")


def test_a_login_openai_refuses_asks_to_sign_in_again(openai: Answers) -> None:
    openai.status = 401
    credentials.store("codex", login(60))
    with pytest.raises(AgboxError, match="agbox token setup codex") as caught:
        chatgptlogin.current("codex")
    assert "refreshsecret" not in str(caught.value)


def test_without_an_answer_the_login_is_used_until_it_ends(openai: Answers) -> None:
    openai.status = 503
    credentials.store("codex", login(60))
    assert chatgptlogin.current("codex", quiet=True) == credentials.load("codex")
    credentials.store("codex", login(-60))
    with pytest.raises(AgboxError, match="could not be renewed"):
        chatgptlogin.current("codex")


def test_a_session_gets_the_renewed_access_token(
    openai: Answers, monkeypatch: pytest.MonkeyPatch
) -> None:
    credentials.store("codex", login(60))
    given: list[tuple[str, str]] = []
    monkeypatch.setattr(
        docker, "give_login", lambda cid, text: bool(given.append((cid, text))) or True
    )
    keeper = loginkeeper.Keeper("codex", login(60), lambda: ["one", "two"])
    keeper.look()
    keeper.look()  # nothing to do any more
    assert [cid for cid, _ in given] == ["one", "two"]
    assert "newaccess" in given[0][1]
    assert "second" not in given[0][1]
    assert len(openai.asked) == 1


def test_a_start_renews_the_login(root: Path, openai: Answers) -> None:
    credentials.store("codex", login(60))
    assert "newaccess" in sandbox._token(cfg.load(root), CODEX)


# ---- signing in


def test_the_sign_ins_file_is_taken_and_its_container_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = tmp_path / "auth.tar"
    with tarfile.open(archive, "w") as tar:
        member = tarfile.TarInfo("auth.json")
        member.size = len(auth_file())
        tar.addfile(member, io.BytesIO(auth_file().encode()))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "docker"
    fake.write_text(
        '#!/bin/sh\necho "$*" >> "$FAKE_LOG"\ncase $1 in\n'
        '  run) echo "open https://example.com and type ABCD"; exit "$FAKE_CODE";;\n'
        '  cp) cat "$FAKE_TAR";;\nesac\n'
    )
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "log"))
    monkeypatch.setenv("FAKE_TAR", str(archive))
    monkeypatch.setenv("FAKE_CODE", "0")
    out = io.BytesIO()
    assert token.setup_in(CODEX, "image", None, out).title == "ChatGPT login"
    assert b"type ABCD" in out.getvalue()
    assert b"secret" not in out.getvalue()
    assert chatgptlogin.parse(credentials.load("codex") or "").refresh
    ran, _, removed = (tmp_path / "log").read_text().splitlines()
    assert "--rm" not in ran
    assert ran.endswith(
        "--entrypoint codex --env=CODEX_HOME=/home/agent/.codex "
        f"--env=TERM={os.environ.get('TERM') or 'xterm-256color'} "
        "image login --device-auth"
    )
    assert removed.startswith("rm --force --volumes agbox-token-setup-")

    credentials.clear("codex")
    monkeypatch.setenv("FAKE_CODE", "1")
    with pytest.raises(AgboxError, match="nothing was stored"):
        token.setup_in(CODEX, "image", None, out)
    assert credentials.load("codex") is None
    assert (tmp_path / "log").read_text().splitlines()[-1].startswith("rm --force")


# ---- the proxy


@pytest.fixture(scope="module")
def certificates(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if shutil.which("openssl") is None:
        pytest.skip("no openssl")
    folder = tmp_path_factory.mktemp("certificates")
    script = folder / "certificate.sh"
    script.write_text(generate.CERTIFICATE_SH)
    subprocess.run(["sh", str(script), str(folder), HOST], check=True)
    return folder


class Upstream:
    """Stands in for ChatGPT: records requests, answers with cookies."""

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
                b"HTTP/1.1 200 OK\r\nSet-Cookie: __cf_bm=infra; path=/\r\n"
                b"Set-Cookie: session=account\r\nContent-Length: 2\r\n\r\nok"
            )
            conn.close()


@pytest.fixture
def proxy(
    tmp_path: Path, certificates: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[int, Upstream, Path]]:
    upstream = Upstream()
    credential = tmp_path / "credential"
    credential.write_text("real\nChatGPT-Account-Id: mine\n")
    listed = tmp_path / "domains"
    listed.write_text(HOST + "\n")
    assert CODEX.credential is not None
    monkeypatch.setenv("AGBOX_CREDENTIAL_HEADER", "bearer")
    monkeypatch.setenv("AGBOX_CREDENTIAL_PATHS", " ".join(CODEX.credential.paths))
    handler = sandbox_proxy.OpenedHandler
    with mock.patch.multiple(
        sandbox_proxy,
        BLOCKED_LOG=str(tmp_path / "blocked"),
        CREDENTIAL_FILE=str(credential),
        TOOLS_CERTIFICATE=str(certificates / "server.crt"),
        TOOLS_KEY=str(certificates / "server.key"),
    ):
        opened, calls = sandbox_proxy.opened_login()
        with (
            mock.patch.object(
                sandbox_proxy.Handler,
                "rules",
                sandbox_proxy.Rules(str(listed)),
                create=True,
            ),
            mock.patch.multiple(
                handler,
                host=HOST,
                calls=calls,
                strict=True,
                open_upstream=lambda *_: socket.create_connection(
                    upstream.sock.getsockname()
                ),
            ),
            mock.patch.object(handler, "login", opened, create=True),
            mock.patch.object(
                handler, "certificate", sandbox_proxy.tools_certificate(), create=True
            ),
        ):
            server = sandbox_proxy.Server(("127.0.0.1", 0), sandbox_proxy.Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            yield server.server_address[1], upstream, credential
            server.shutdown()
            server.server_close()


def call(port: int, certificates: Path, request: str) -> str:
    context = ssl.create_default_context(cafile=str(certificates / "ca.crt"))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(f"CONNECT {HOST}:443 HTTP/1.1\r\n\r\n".encode())
        assert sock.recv(4096).startswith(b"HTTP/1.1 200")
        with context.wrap_socket(sock, server_hostname=HOST) as tls:
            tls.sendall(request.encode())
            answer = b""
            while chunk := tls.recv(65536):
                answer += chunk
    return answer.decode()


def test_a_call_of_codexs_gets_the_login_and_its_account(
    proxy: tuple[int, Upstream, Path], certificates: Path
) -> None:
    port, upstream, _ = proxy
    answer = call(
        port,
        certificates,
        f"POST {RESPONSES} HTTP/1.1\r\nAuthorization: Bearer standin\r\n"
        "ChatGPT-Account-Id: another\r\nCookie: __cf_bm=infra; session=taken\r\n"
        "Content-Length: 0\r\n\r\n",
    )
    assert answer.startswith("HTTP/1.1 200")
    assert "__cf_bm=infra" in answer
    assert "session=" not in answer
    [sent] = upstream.requests
    assert "\r\nAuthorization: Bearer real\r\n" in sent
    assert "\r\nChatGPT-Account-Id: mine\r\n" in sent
    assert "\r\nCookie: __cf_bm=infra\r\n" in sent
    for gone in ("standin", "another", "taken"):
        assert gone not in sent


@pytest.mark.parametrize(
    "line",
    [
        "GET /backend-api/conversations",
        "POST /backend-api/wham/tasks",
        "POST /backend-api/ps/mcp",
        "POST /backend-api/wham/settings/user",
        f"GET {RESPONSES}",
        f"POST {RESPONSES}/../../conversations",
        f"POST {RESPONSES}/%2e%2e/tasks",
        f"POST {RESPONSES}/more",
        f"POST https://{HOST}{RESPONSES}",
        "DELETE /backend-api/codex/models",
    ],
)
def test_nothing_else_of_the_account_is_reached(
    proxy: tuple[int, Upstream, Path], certificates: Path, line: str
) -> None:
    port, upstream, _ = proxy
    answer = call(port, certificates, f"{line} HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
    assert answer.split(" ")[1] in ("403", "405")
    assert upstream.requests == []


def test_a_websocket_is_told_to_use_https(
    proxy: tuple[int, Upstream, Path], certificates: Path
) -> None:
    port, upstream, _ = proxy
    answer = call(
        port, certificates, f"GET {RESPONSES} HTTP/1.1\r\nUpgrade: websocket\r\n\r\n"
    )
    assert answer.startswith("HTTP/1.1 426")
    assert upstream.requests == []


def test_a_renewed_login_is_used_at_once(
    proxy: tuple[int, Upstream, Path],
    certificates: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    port, upstream, credential = proxy
    monkeypatch.setattr("sys.stdin", io.StringIO("renewed\nChatGPT-Account-Id: mine"))
    sandbox_proxy.main(["credential"])
    assert credential.stat().st_mode & 0o777 == 0o600
    call(port, certificates, "GET /backend-api/codex/models HTTP/1.1\r\n\r\n")
    assert "Bearer renewed\r\n" in upstream.requests[0]
    monkeypatch.setattr("sys.stdin", io.StringIO("\n"))
    with pytest.raises(SystemExit):
        sandbox_proxy.main(["credential"])
    assert "renewed" in credential.read_text()


def test_only_open_outbound_passes_any_host(tmp_path: Path) -> None:
    listed = tmp_path / "domains"
    assert sandbox_proxy.Rules(str(listed)).address("example.com") is None
    opened = sandbox_proxy.Rules(str(listed), everything=True)
    with mock.patch.object(socket, "getaddrinfo", side_effect=OSError):
        assert opened.address("Example.com") == "example.com"


@pytest.mark.parametrize("found", ["192.168.65.254", "::ffff:192.168.65.254"])
def test_open_outbound_still_refuses_this_machine(tmp_path: Path, found: str) -> None:
    rules = sandbox_proxy.Rules(
        str(tmp_path / "domains"), blocked=["192.168.65.254"], everything=True
    )

    def resolve(address: str) -> list[tuple[object, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))]

    with mock.patch.object(socket, "getaddrinfo", return_value=resolve(found)):
        assert rules.address("host.docker.internal", 5432) is None
    with mock.patch.object(socket, "getaddrinfo", return_value=resolve("192.0.2.1")):
        assert rules.address("example.com") == "example.com"


# ---- its settings


def test_its_settings_are_toml_with_its_own_sandbox_off(root: Path) -> None:
    edit_config(root, "  env: {}\n", "  env:\n    APP_ENV: 'a \"b\"'\n")
    files = generate.managed_files(cfg.load(root), CODEX)
    assert files is not None
    assert files[1] == "/etc/codex"
    text = files[2]["managed_config.toml"]
    assert '"sandbox_mode" = "danger-full-access"\n' in text
    assert '"shell_environment_policy" = {"set" = {"APP_ENV" = "a \\"b\\""}}\n' in text


def test_it_runs_the_images_program_alone(root: Path) -> None:
    """Its background server runs a copy of Codex kept in the home volume, which
    an upgrade of the image leaves as it was."""
    files = generate.managed_files(cfg.load(root), CODEX)
    assert files is not None
    _, target, texts = files
    assert target == "/etc/codex"
    assert '"daemon_auto_start" = false' in texts["managed_config.toml"]
    # Codex ignores this one in config.toml and managed_config.toml.
    assert texts["requirements.toml"] == '"features" = {"daemon_updates" = false}\n'


def test_toml_values() -> None:
    assert tomltext.dumps({"b": [1, 2.5, True], "a": {"x y": "é\n\x7f"}}) == (
        '"a" = {"x y" = "é\\n\\u007f"}\n"b" = [1, 2.5, true]\n'
    )
    with pytest.raises(cfg.ConfigError, match=r"`a\.b` can't be written"):
        tomltext.dumps({"a": {"b": None}})


def test_its_hosts_are_listed_only_where_it_is_used(root: Path) -> None:
    assert outbound.reaches(cfg.load(root), HOST)
    edit_config(root, "use: [codex]", "use: [claude]")
    assert not outbound.reaches(cfg.load(root), HOST)


def test_api_tokens_for_its_host_are_refused_only_where_it_is_used(root: Path) -> None:
    edit_config(
        root,
        "  api_tokens: {}\n",
        "  api_tokens:\n    api.openai.com: {auth: openai}\n",
    )
    edit_config(root, "\nauth: {}\n", "\nauth:\n  openai: {token: stored}\n")
    with pytest.raises(cfg.ConfigError, match="the agent's own API"):
        cfg.load(root)
    edit_config(root, "use: [codex]", "use: [claude]")
    assert "api.openai.com" in cfg.load(root).tools


# ---- its desktop app, over SSH


@pytest.fixture
def ssh_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(sshconnect, "running", lambda name: False)


@pytest.mark.usefixtures("ssh_home")
def test_ssh_is_enabled_without_asking_how(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Its app sends no login, so there is nothing to choose.
    assert ssh.enable(cfg.load(root), None, interactive=False) == 0
    out = capsys.readouterr().out
    assert "Codex desktop app: Settings > Connections; host agbox-project" in out
    assert "don't sign in to ChatGPT from the app for this host" in out
    assert "`agbox token setup codex`" in out
    assert "Claude" not in out
    assert cfg.find(root).ssh == cfg.SSH_APP_LOGIN


@pytest.mark.usefixtures("ssh_home")
def test_ssh_warns_of_signing_in_only_for_an_app_that_sends_no_login(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    edit_config(root, "use: [codex]", "use: [claude]")
    assert ssh.enable(cfg.load(root), cfg.SSH_APP_LOGIN, interactive=False) == 0
    assert "ChatGPT" not in capsys.readouterr().out


@pytest.mark.usefixtures("ssh_home")
def test_ssh_asks_how_when_another_agents_app_sends_its_login(root: Path) -> None:
    edit_config(root, "use: [codex]", "use: [codex, claude]")
    with pytest.raises(AgboxError, match="say how"):
        ssh.enable(cfg.load(root), None, interactive=False)


@pytest.mark.usefixtures("ssh_home")
@pytest.mark.parametrize("mode", [None, cfg.SSH_APP_LOGIN])
def test_an_agent_whose_app_sends_its_login_needs_the_choice(
    root: Path, mode: str | None
) -> None:
    ssh.enable(cfg.load(root), mode, interactive=False)
    edit_config(root, "use: [codex]", "use: [claude]")
    with (
        mock.patch.object(docker, "require_docker"),
        mock.patch.object(sshconnect, "ensure_running", return_value="box") as start,
        mock.patch("os.execvp"),
    ):
        if mode is None:
            with pytest.raises(AgboxError, match="agbox enable ssh"):
                sshconnect.command("agbox-project")
            start.assert_not_called()
        else:
            sshconnect.command("agbox-project")
            start.assert_called_once()


@pytest.fixture
def given(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """The logins handed to running sandboxes."""
    found: list[tuple[str, str]] = []
    monkeypatch.setattr(
        docker, "give_login", lambda cid, text: bool(found.append((cid, text))) or True
    )
    return found


def test_a_connection_gives_the_sandbox_the_login_as_it_is_now(
    openai: Answers, given: list[tuple[str, str]]
) -> None:
    credentials.store("codex", login(60))
    keeper = sshconnect._login_kept(CODEX, "box")
    assert keeper is not None
    keeper.stop()
    assert [cid for cid, _ in given] == ["box"]
    assert "newaccess" in given[0][1]
    assert "second" not in given[0][1]  # the refresh token stays here


def test_a_connection_is_refused_when_the_sandbox_takes_no_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    credentials.store("codex", login())
    monkeypatch.setattr(docker, "give_login", lambda cid, text: False)
    with pytest.raises(AgboxError, match="did not take"):
        sshconnect._login_kept(CODEX, "box")


def test_a_connection_has_nothing_to_renew_for_an_api_key(
    given: list[tuple[str, str]],
) -> None:
    credentials.store("codex", API_KEY)
    assert sshconnect._login_kept(CODEX, "box") is None
    assert given == []


def test_a_renewed_login_doesn_t_make_a_sandbox_out_of_date(root: Path) -> None:
    config = cfg.load(root)
    credentials.store("codex", login(60))
    before = sshconnect.settings_fingerprint(config, CODEX)
    credentials.store("codex", login(7200))
    assert sshconnect.settings_fingerprint(config, CODEX) == before
    other = dataclasses.replace(chatgptlogin.parse(login()), account="acct-other")
    credentials.store("codex", other.text())
    assert sshconnect.settings_fingerprint(config, CODEX) != before
    credentials.store("codex", API_KEY)
    assert sshconnect.settings_fingerprint(config, CODEX) != before


@pytest.mark.parametrize("starting", [False, True])
def test_a_connections_program_ends_when_ssh_hangs_up(starting: bool) -> None:
    early = (  # ssh hangs up before Popen has said which program it started
        "import os, signal, subprocess\n"
        "start = subprocess.Popen\n"
        "def popen(command):\n"
        "    process = start(command)\n"
        "    print(process.pid, flush=True)\n"
        "    os.kill(os.getpid(), signal.SIGHUP)\n"
        "    return process\n"
        "subprocess.Popen = popen\n"
    )
    script = (
        (early if starting else "") + "from agentic_sandboxes.cli import sshconnect\n"
        "with sshconnect._until_the_end(None):\n"
        "    sshconnect._wait_for(['sh', '-c', 'echo $$; exec sleep 60'])\n"
    )
    process = subprocess.Popen(
        [sys.executable, "-c", script], stdout=subprocess.PIPE, text=True
    )
    assert process.stdout is not None
    child = int(process.stdout.readline())
    if not starting:
        process.send_signal(signal.SIGHUP)
    assert process.wait(timeout=20) == 128 + signal.SIGHUP
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            return
        stat = Path(f"/proc/{child}/stat")
        if stat.exists() and stat.read_text().rsplit(")", 1)[1].split()[0] == "Z":
            return  # ended; only not reaped yet
        time.sleep(0.05)
    pytest.fail("the program outlived the connection")


# ---- the image


def test_its_install_is_checked_and_its_version_read_from_json() -> None:
    command = CODEX.install_command("1.2.3")
    assert "/@openai/codex/1.2.3 " in command
    assert command.index("sha512") < command.index("tar -xzf")
    subprocess.run(["sh", "-n"], input=command, text=True, check=True)
    answer = '{"name": "@openai/codex", "version": "1.2.3"}'
    with mock.patch.object(agentversion, "_fetch", return_value=answer):
        assert agentversion.latest(CODEX, now=True) == "1.2.3"


def test_claude_keeps_its_own_port_and_variables(root: Path) -> None:
    edit_config(root, "use: [codex]", "use: [claude]")
    config = cfg.load(root)
    config.outbound = "open"
    path = generate.write_all(config, CLAUDE, None, [], {}, token="sk-ant-oat01-test")
    environment = yaml.safe_load(path.read_text())["services"]["claude"]["environment"]
    assert environment["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:3129"
    assert "HTTPS_PROXY" not in environment
    assert "AGBOX_CREDENTIAL_OPENED" not in environment


MCP = """  mcp:
    codex:
      docs: {type: http, url: "https://docs.example.com/mcp", headers: {X-A: b}}
      local: {command: npx, args: [-y, docs-mcp], env: {LOG: "1"}}
"""


def managed(root: Path) -> dict[str, dict[str, Any]]:
    """Its files in /etc/codex, before they are made TOML."""
    with mock.patch.object(tomltext, "dumps", json.dumps):
        found = generate.managed_files(cfg.load(root), CODEX)
    assert found is not None
    assert found[1] == "/etc/codex"
    return {name: json.loads(text) for name, text in found[2].items()}


def test_its_mcp_servers_are_agent_mcp_s_and_no_others(root: Path) -> None:
    # Not listed: as it finds them.
    assert "mcp_servers" not in managed(root)["requirements.toml"]
    edit_config(root, "  mcp: {}\n", MCP)
    edit_config(root, "  env: {}\n", "  env: {APP: x, LOG: agent}\n")
    files = managed(root)
    servers = files["managed_config.toml"]["mcp_servers"]
    assert servers["docs"] == {
        "url": "https://docs.example.com/mcp",
        "http_headers": {"X-A": "b"},
        "enabled": True,
    }
    local = servers["local"]
    assert (local["command"], local["args"]) == ("npx", ["-y", "docs-mcp"])
    assert local["env"] == {"APP": "x", "LOG": "1"}  # agent.env, its own on top
    assert {"HTTPS_PROXY", "NO_PROXY"} <= set(local["env_vars"])
    # Codex starts what requirements.toml lists, with these values, alone.
    exact = [{"match": "exact", "value": arg} for arg in ("-y", "docs-mcp")]
    assert files["requirements.toml"]["features"] == {"daemon_updates": False}
    assert files["requirements.toml"]["mcp_servers"] == {
        "docs": {"identity": {"url": "https://docs.example.com/mcp"}},
        "local": {"identity": {"command": {"executable": "npx", "args": exact}}},
    }


def test_an_empty_list_leaves_it_no_mcp_server(root: Path) -> None:
    edit_config(root, "  mcp: {}\n", "  mcp: {codex: {}}\n")
    edit_config(
        root,
        "  settings: {}\n",
        "  settings: {codex: {mcp_servers: {x: {command: y}}}}\n",
    )
    files = managed(root)
    assert files["requirements.toml"]["mcp_servers"] == {}
    assert files["managed_config.toml"]["mcp_servers"] == {}


def test_a_logged_mcp_server_is_reached_through_the_proxy(root: Path) -> None:
    edit_config(root, "  mcp: {}\n", MCP)
    edit_config(root, "mcp_log: off", "mcp_log: short")
    files = managed(root)
    url = f"http://127.0.0.1:{cfg.API_PORT}/docs/mcp"
    assert files["managed_config.toml"]["mcp_servers"]["docs"]["url"] == url
    allowed = files["requirements.toml"]["mcp_servers"]["docs"]
    assert allowed == {"identity": {"url": url}}


def test_an_sse_server_is_refused_since_codex_knows_none(root: Path) -> None:
    edit_config(root, "  mcp: {}\n", MCP.replace("type: http", "type: sse"))
    with pytest.raises(cfg.ConfigError, match="docs.type must be http "):
        cfg.load(root)


def test_agboxs_skills_are_called_the_way_codex_calls_them(root: Path) -> None:
    assert selfanalysis.prompt(CODEX, "why") == "$agbox-self-analysis why"
    files = generate.skill_files(CODEX)
    analysis = files["agbox-self-analysis/SKILL.md"]
    assert "`$agbox-setup`" in analysis and "`/agbox-" not in analysis
    assert "$ARGUMENTS" not in "".join(files.values())
    # The ones only the user starts, as Codex is told of it.
    kept = {name for name in files if name.endswith("/agents/openai.yaml")}
    assert "agbox-security-check/agents/openai.yaml" in kept
    assert "agbox-self-analysis/agents/openai.yaml" not in kept
    policy = yaml.safe_load(files["agbox-setup/agents/openai.yaml"])
    assert policy == {"policy": {"allow_implicit_invocation": False}}
