# SPDX-License-Identifier: GPL-3.0-or-later
"""security.inject's mailboxes (imaps://): Python's own IMAP client, through
the proxy, to a server that stands in for the real one."""

from __future__ import annotations

import imaplib
import json
import re
import shutil
import socket
import ssl
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import auth, generate, outbound, sandbox_imap, sandbox_proxy
from agentic_sandboxes import config as cfg
from agentic_sandboxes.cli import sandbox
from agentic_sandboxes.errors import AgboxError
from tests.helpers import commit, edit_config, project

HOST = "imap.example.com"
PASSWORD = 'made-up"app\\pass'
PLACEHOLDER = "agbox:secret:test-mail"
RULE = f'[{{url: "imaps://{HOST}", fields: {{password: "{{test-mail}}"}}}}]'
LIMIT = f'{{"imaps://{HOST}": {{paths: [Agent tests, Größe]}}}}'
MAIL = f"Subject: hi\r\n\r\nA1 OK {{5}}\r\nyour password is {PASSWORD}\r\n"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = project(tmp_path)
    edit_config(root, "auth: {}\n", "auth:\n  test-mail:\n    token: stored\n")
    return commit(root)


def give(root: Path, rules: str = RULE, limits: str = "{}") -> cfg.Config:
    edit_config(root, "  inject: []\n", f"  inject: {rules}\n")
    edit_config(root, "  limits: {}\n", f"  limits: {limits}\n")
    return cfg.load(root)


# ---- settings


def test_a_mailbox_is_an_address_like_any_other(root: Path) -> None:
    config = give(root, limits=LIMIT)
    assert config.mailboxes == {
        HOST: cfg.Mailbox({"password": "test-mail"}, folders=("Agent tests", "Größe"))
    }
    assert not config.injected
    assert not config.limited
    assert config.site_hosts == [HOST]
    assert config.only_injected("test-mail")
    assert config.tool_environment["AGBOX_SECRET_TEST_MAIL"] == PLACEHOLDER


@pytest.mark.parametrize(
    ("rules", "limits", "message"),
    [
        (RULE.replace(HOST, HOST + ":993"), "{}", "without a port"),
        (RULE.replace(HOST, HOST + "/INBOX"), "{}", "without a port"),
        (RULE.replace("password:", "pass:"), "{}", "`fields` alone"),
        (RULE.replace("}}]", "}, methods: [GET]}]"), "{}", "`fields` alone"),
        (RULE.replace("{test-mail}", "{created}"), "{}", "a stored secret"),
        (RULE.replace("{test-mail}", "{gone}"), "{}", "doesn't name"),
        (RULE[:-1] + "," + RULE[1:], "{}", "already fills"),
        ("[]", LIMIT, "has no rule"),
        (RULE, LIMIT.replace("paths: [", "paths: ['a*', "), "exact names"),
        (RULE, LIMIT.replace("paths:", "allow:"), "takes `methods` and `paths`"),
        (RULE, LIMIT.replace("paths: [", "methods: [STORE, "), "reading alone"),
    ],
)
def test_any_other_mailbox_is_refused(
    root: Path, rules: str, limits: str, message: str
) -> None:
    with pytest.raises(cfg.ConfigError, match=message):
        give(root, rules, limits)


def test_a_mailbox_needs_its_port_on_the_outbound_list(root: Path) -> None:
    config = give(root)
    with mock.patch.object(auth, "injected", return_value=PASSWORD):
        for listed, reached in ((HOST, False), (f"{HOST}:993", True)):
            effective = ({listed: ""}, {})
            with mock.patch.object(outbound, "effective", return_value=effective):
                if reached:
                    found = sandbox._inject_secrets(config)
                    assert found == {"test-mail": PASSWORD}
                    continue
                with pytest.raises(AgboxError, match=f"agbox allow {HOST}:993"):
                    sandbox._inject_secrets(config)
        config.outbound = "open"
        with pytest.raises(AgboxError, match="needs `outbound: strict`"):
            sandbox._inject_secrets(config)


# ---- the proxy


class Server:
    """A mail server that does what it is told, and notes it."""

    def __init__(self) -> None:
        self.lines: list[str] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            conn, _ = self.sock.accept()
            with conn, conn.makefile("rwb") as file:
                file.write(
                    b"* OK [CAPABILITY IMAP4rev1 IDLE AUTH=PLAIN UNSELECT] hi\r\n"
                )
                file.flush()
                for raw in file:
                    self.lines.append(raw.decode().rstrip("\r\n"))
                    tag, verb, *_ = self.lines[-1].split(" ", 2)
                    file.write(self.answer(verb) + f"{tag} OK done\r\n".encode())
                    file.flush()
                    if verb == "LOGOUT":
                        break

    def answer(self, verb: str) -> bytes:
        if verb == "CAPABILITY":
            return b"* CAPABILITY IMAP4rev1 IDLE ENABLE AUTH=PLAIN UNSELECT\r\n"
        if verb == "EXAMINE":
            return b"* 1 EXISTS\r\n"
        if verb == "SEARCH":
            return b"* SEARCH 1\r\n"
        if verb == "LIST":
            return b'* LIST () "/" "Private"\r\n'
        if verb == "FETCH":
            return f"* 1 FETCH (BODY[] {{{len(MAIL)}}}\r\n{MAIL})\r\n".encode()
        return b""


class Client(imaplib.IMAP4):
    """Python's client, as it connects through a proxy."""

    def __init__(self, port: int, authority: Path) -> None:
        self.through = port
        self.authority = authority
        super().__init__(HOST, 993)

    def open(
        self, host: str = "", port: int = 993, timeout: float | None = None
    ) -> None:
        sock = socket.create_connection(("127.0.0.1", self.through), timeout=5)
        sock.sendall(f"CONNECT {HOST}:993 HTTP/1.1\r\n\r\n".encode())
        assert sock.recv(4096).startswith(b"HTTP/1.1 200")
        context = ssl.create_default_context(cafile=str(self.authority))
        self.sock = context.wrap_socket(sock, server_hostname=HOST)
        self.file = self.sock.makefile("rb")


@pytest.fixture(scope="module")
def certificates(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if shutil.which("openssl") is None:
        pytest.skip("no openssl")
    out = tmp_path_factory.mktemp("certificates")
    (out / "certificate.sh").write_text(generate.CERTIFICATE_SH)
    subprocess.run(["sh", str(out / "certificate.sh"), str(out), HOST], check=True)
    return out


@pytest.fixture(params=["{}", LIMIT], ids=["whole", "limited"])
def mail(
    request: pytest.FixtureRequest, root: Path, tmp_path: Path, certificates: Path
) -> Iterator[tuple[Client, Server, Path]]:
    config = give(root, limits=request.param)
    setup = tmp_path / "inject.json"
    setup.write_text(generate.inject_setup(config, {"test-mail": PASSWORD}))
    (tmp_path / "domains").write_text(f"{HOST}:993\n")
    server = Server()

    def connect(_: object, __: str) -> socket.socket:
        return socket.create_connection(server.sock.getsockname())

    handler = sandbox_proxy.MailHandler
    with (
        mock.patch.multiple(
            sandbox_proxy,
            BLOCKED_LOG=str(tmp_path / "blocked"),
            INJECT_SETUP=str(setup),
            TOOLS_CERTIFICATE=str(certificates / "server.crt"),
            TOOLS_KEY=str(certificates / "server.key"),
        ),
        mock.patch.object(
            sandbox_proxy.Handler,
            "rules",
            sandbox_proxy.Rules(str(tmp_path / "domains")),
            create=True,
        ),
        mock.patch.object(handler, "open_upstream", connect),
    ):
        assert sandbox_proxy.inject_sites([HOST]) == {}
        boxes = sandbox_proxy.mailboxes()
        certificate = sandbox_proxy.tools_certificate()
        with (
            mock.patch.object(handler, "boxes", boxes),
            mock.patch.object(handler, "certificate", certificate, create=True),
        ):
            proxy = sandbox_proxy.Server(("127.0.0.1", 0), sandbox_proxy.Handler)
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            yield (
                Client(proxy.server_address[1], certificates / "ca.crt"),
                server,
                tmp_path / "blocked",
            )
            proxy.shutdown()
            proxy.server_close()


def told(server: Server) -> list[str]:
    """What reached the server, without the tags."""
    return [line.split(" ", 1)[1] for line in server.lines]


def test_a_script_reads_a_mail_without_the_password(
    mail: tuple[Client, Server, Path],
) -> None:
    client, server, _ = mail
    assert set(client.capabilities) == {"IMAP4REV1", "UNSELECT"}
    assert client.login("me@example.com", PLACEHOLDER)[0] == "OK"
    assert server.lines[-1].endswith(' LOGIN "me@example.com" "made-up\\"app\\\\pass"')
    assert client.select('"Agent tests"') == ("OK", [b"1"])
    assert told(server)[-1] == 'EXAMINE "Agent tests"'
    assert client.search(None, "FROM", '"shop"') == ("OK", [b"1"])
    status, found = client.fetch("1", "(BODY[])")
    assert status == "OK"
    text = found[0][1].decode()  # type: ignore[index]
    # Whole, and with the password it repeats starred out.
    assert text == MAIL.replace(PASSWORD, "*" * len(PASSWORD))
    assert client.logout()[0] == "BYE" or told(server)[-1] == "LOGOUT"


def test_only_the_placeholder_logs_in(mail: tuple[Client, Server, Path]) -> None:
    client, server, blocked = mail
    before = len(server.lines)
    for password in ("another", PLACEHOLDER + "x", PASSWORD):
        with pytest.raises(imaplib.IMAP4.error, match="only with the placeholder"):
            client.login("me@example.com", password)
    with pytest.raises(imaplib.IMAP4.error, match="log in with LOGIN"):
        client.authenticate("PLAIN", lambda _: b"")
    assert len(server.lines) == before
    assert f"{HOST}:993 (LOGIN)" in blocked.read_text()


def test_nothing_but_reading_goes_through(mail: tuple[Client, Server, Path]) -> None:
    client, server, _ = mail
    client.login("me@example.com", PLACEHOLDER)
    client.select('"Agent tests"')
    before = len(server.lines)
    for call in (
        lambda: client.store("1", "+FLAGS", "\\Deleted"),
        lambda: client.copy("1", "INBOX"),
        lambda: client.uid("MOVE", "1", "INBOX"),
        client.expunge,
        lambda: client.create("new"),
        lambda: client.delete("INBOX"),
        lambda: client.rename("INBOX", "b"),
        lambda: client.append("INBOX", "", "", f"x {PLACEHOLDER}".encode()),
    ):
        try:
            status, _ = call()  # type: ignore[no-untyped-call]
        except imaplib.IMAP4.error:
            status = "NO"
        assert status == "NO"
    assert len(server.lines) == before
    # The placeholder is swapped in the login alone.
    client.search(None, "TEXT", f'"{PLACEHOLDER}"')
    assert PLACEHOLDER in server.lines[-1]


def test_only_the_listed_folders_open(
    mail: tuple[Client, Server, Path], request: pytest.FixtureRequest
) -> None:
    client, server, _ = mail
    limited = bool(sandbox_proxy.MailHandler.boxes[HOST].folders)
    client.login("me@example.com", PLACEHOLDER)
    for folder in ("INBOX", "Private", '"agent tests"'):
        assert client.select(folder)[0] == ("NO" if limited else "OK")
        assert client.status(folder, "(MESSAGES)")[0] == ("NO" if limited else "OK")
    assert client.select('"Gr&APYA3w-e"')[0] == "OK"
    names = str(client.list())
    assert ("Private" in names) is not limited
    assert ("Agent tests" in names) is limited


@pytest.mark.parametrize(
    "sent",
    [
        b"x1 NOOP\nx2 DELETE INBOX\r\n",
        b"x1 NOOP \r\n",
        b'x1 SEARCH TEXT "a\0b"\r\n',
        b"x1 SEARCH TEXT {17+}\r\na\r\nx2 DELETE INBO\r\n",
        b'x1 EXAMINE {3+}\r\na"b (CONDSTORE)\r\n',
        b"x1 SELECT\r\n",
        b"x1\r\n",
    ],
)
def test_no_second_command_hides_in_one(
    mail: tuple[Client, Server, Path], sent: bytes
) -> None:
    client, server, _ = mail
    client.login("me@example.com", PLACEHOLDER)
    before = len(server.lines)
    client.sock.sendall(sent)
    answer = client.file.readline()
    assert re.match(rb"(x1|\*) BAD agbox: ", answer)
    client.sock.sendall(b"x3 NOOP\r\n")
    assert client.file.readline().startswith(b"x3 OK")
    assert server.lines[before:] == ["x3 NOOP"]


def test_folder_names_are_written_as_imap_does() -> None:
    assert sandbox_imap.encoded("Größe & Maß") == "Gr&APYA3w-e &- Ma&AN8-"
    assert sandbox_imap.encoded("台北") == "&U,BTFw-"


def test_a_missing_mailbox_secret_stops_the_proxy(tmp_path: Path) -> None:
    setup = tmp_path / "inject.json"
    box = {"fields": {"password": "gone"}, "methods": [], "folders": []}
    setup.write_text(json.dumps({"secrets": {}, "mailboxes": {HOST: box}}))
    with (
        mock.patch.object(sandbox_proxy, "INJECT_SETUP", str(setup)),
        pytest.raises(SystemExit, match="mailboxes"),
    ):
        sandbox_proxy.mailboxes()
