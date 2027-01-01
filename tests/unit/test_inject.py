# SPDX-License-Identifier: GPL-3.0-or-later
"""security.inject: the settings, what the sandbox gets, and the proxy putting
secrets where a rule says, and nowhere else."""

from __future__ import annotations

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
from urllib.parse import parse_qs

import pytest
import yaml

from agentic_sandboxes import auth, generate, outbound, sandbox_inject, sandbox_proxy
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import auth as auth_cli
from agentic_sandboxes.cli import sandbox
from agentic_sandboxes.errors import AgboxError
from agentic_sandboxes.providers import onepassword
from tests.helpers import commit, edit_config, project

HOST = "login.example.com"
LOGIN = "/realms/dev/authenticate"
AUTH = (
    "auth:\n  staff-password:\n    token: stored\n"
    "  staff-2fa:\n    token: stored\n  key:\n    token: stored\n"
)
RULE = (
    f'[{{url: "https://{HOST}{LOGIN}", fields: {{password: "{{staff-password}}",'
    ' otp: "{staff-2fa}"}}]'
)
# Made up; the 2FA secret is RFC 6238's own test key.
PASSWORD = "p:ss&w=rd+%made-up"
TOTP_KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
TOTP_LINK = f"otpauth://totp/Example:me?secret={TOTP_KEY}&issuer=Example"
SECRETS = {"staff-password": PASSWORD, "staff-2fa": TOTP_LINK}


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = project(tmp_path)
    edit_config(root, "auth: {}\n", AUTH)
    return commit(root)


def give(root: Path, rules: str) -> cfg.Config:
    edit_config(root, "  inject: []\n", f"  inject: {rules}\n")
    return cfg.load(root)


# ---- settings


def test_a_rule_and_its_placeholders(root: Path) -> None:
    config = give(root, RULE)
    assert config.injected == (
        cfg.InjectRule(
            HOST, LOGIN, fields={"password": ("staff-password",), "otp": ("staff-2fa",)}
        ),
    )
    environment = config.tool_environment
    assert environment["AGBOX_SECRET_STAFF_PASSWORD"] == "agbox:secret:staff-password"
    assert environment["SSL_CERT_FILE"] == cfg.CA_BUNDLE


@pytest.mark.parametrize(
    ("rules", "message"),
    [
        ("{a: b}", "must be a list"),
        ('[{url: "https://a.example.com/x"}]', "say where"),
        ('[{url: "http://a.example.com/x", fields: {p: "{key}"}}]', "one https"),
        ('[{url: "https://a.example.com:8443/", fields: {p: "{key}"}}]', "one https"),
        ('[{url: "https://*.example.com/", fields: {p: "{key}"}}]', "one https"),
        ('[{url: "https://a.example.com/x?y=1", fields: {p: "{key}"}}]', "one https"),
        ('[{url: "https://a.example.com/../x", fields: {p: "{key}"}}]', "one https"),
        ('[{url: "https://a.example.com/", fields: {p: {key: null}}}]', "in quotes"),
        ('[{url: "https://a.example.com/", fields: {p: "x{key}"}}]', "write"),
        ('[{url: "https://a.example.com/", fields: {p: "{gone}"}}]', "doesn't name"),
        ('[{url: "https://a.example.com/", headers: {Cookie: "{key}"}}]', "can't hold"),
        ('[{url: "https://a.example.com/", other: 1}]', "unknown key"),
        (
            '[{url: "https://a.example.com/", fields: {p: "{key}"}, methods: [TRACE]}]',
            "methods",
        ),
        ('[{url: "https://api.anthropic.com/", fields: {p: "{key}"}}]', "agent's own"),
        (
            '[{url: "https://a.example.com/x", fields: {p: "{key}"}},'
            ' {url: "https://a.example.com/x", fields: {p: "{staff-2fa}"}}]',
            "already fills",
        ),
        (
            '[{url: "https://a.example.com/", headers: {X-Key: "{key}"}},'
            ' {url: "https://a.example.com/x", headers: {x-key: "{staff-2fa}"}}]',
            "already fills",
        ),
    ],
)
def test_anything_else_is_refused(root: Path, rules: str, message: str) -> None:
    with pytest.raises(cfg.ConfigError, match=message):
        give(root, rules)


def test_no_auth_name_makes_a_variable_of_agboxs_own(root: Path) -> None:
    assert cfg.inject_variable("outbound") == "AGBOX_SECRET_OUTBOUND"
    edit_config(root, "  key:\n", "  staff_2fa:\n")
    with pytest.raises(cfg.ConfigError, match="would share the variable"):
        give(
            root,
            '[{url: "https://a.example.com/", fields:'
            ' {a: "{staff-2fa}", b: "{staff_2fa}"}}]',
        )


def test_the_settings_are_written_back_as_they_were(root: Path) -> None:
    rules = [{"url": f"https://{HOST}{LOGIN}", "fields": {"password": "{key}"}}]
    entry = {"key": {"token": "stored", "kind": "totp"}}
    shared = cfg.render(["claude"], auth=entry, inject=rules)
    assert yaml.safe_load(shared)["security"]["inject"] == rules
    for own in (True, False):
        text = cfg.render_local(inject=rules, own=own)
        assert cfg.local_kept(text, root / cfg.OVERRIDE_NAME) == {"inject": rules}
    text = cfg.render_local(inject=rules, auth=entry)
    path = root / cfg.OVERRIDE_NAME
    assert cfg.local_used_auth(text, path, {}, None, rules) == entry


LIMITED = "www.example.com"


def limit(root: Path, entries: str) -> cfg.Config:
    edit_config(root, "  limits: {}\n", f"  limits: {entries}\n")
    return cfg.load(root)


def test_a_limit_and_the_login_it_lets_through(root: Path) -> None:
    give(root, RULE)
    config = limit(
        root,
        f'{{{LIMITED}: {{}}, {HOST}: {{methods: [GET], allow: ["POST /token"]}}}}',
    )
    assert config.limited == {
        LIMITED: cfg.Limit(("GET", "HEAD"), ()),
        HOST: cfg.Limit(("GET",), (("POST", "/token"), ("POST", LOGIN))),
    }
    assert config.site_hosts == [HOST, LIMITED]


def test_your_own_limit_wins(root: Path) -> None:
    (root / cfg.OVERRIDE_NAME).write_text(
        f"security:\n  limits:\n    {LIMITED}: {{methods: [GET, POST]}}\n"
    )
    config = limit(root, f"{{{LIMITED}: {{}}}}")
    assert config.limited[LIMITED].methods == ("GET", "POST")
    kept = {"limits": {LIMITED: {"methods": ["GET"]}}}
    text = cfg.render_local(**kept)  # type: ignore[arg-type]
    assert cfg.local_kept(text, root / cfg.OVERRIDE_NAME) == kept


@pytest.mark.parametrize(
    ("entries", "message"),
    [
        ("[a]", "must map"),
        ("{'*.example.com': {}}", "one host"),
        ("{a.example.com: null}", "give it"),
        ("{a.example.com: {path: [/x]}}", "unknown key"),
        ("{a.example.com: {paths: []}}", "at least one"),
        ("{a.example.com: {paths: [x]}}", "is not a path"),
        ("{a.example.com: {paths: ['/x?a=1']}}", "is not a path"),
        ("{a.example.com: {paths: ['~/x(']}}", "is not a path"),
        ("{a.example.com: {methods: []}}", "methods"),
        ("{a.example.com: {methods: [get]}}", "methods"),
        ("{a.example.com: {allow: ['/login']}}", "is not a method"),
        ("{a.example.com: {allow: ['POST /a**']}}", "is not a method"),
        ("{a.example.com: {allow: ['POST /a/../b']}}", "is not a method"),
        ("{a.example.com: {allow: ['TRACE /a']}}", "is not a method"),
        ("{api.anthropic.com: {}}", "agent's own"),
    ],
)
def test_any_other_limit_is_refused(root: Path, entries: str, message: str) -> None:
    with pytest.raises(cfg.ConfigError, match=message):
        limit(root, entries)


def test_a_named_host_below_a_limited_one_needs_its_own_limit(root: Path) -> None:
    give(root, RULE)
    with pytest.raises(cfg.ConfigError, match="give it an entry"):
        limit(root, "{example.com: {}}")
    edit_config(root, "{example.com: {}}", f"{{example.com: {{}}, {HOST}: {{}}}}")
    assert set(cfg.load(root).limited) == {"example.com", HOST}


def test_a_limit_needs_strict_outbound_and_says_what_it_leaves(root: Path) -> None:
    config = limit(root, f"{{{LIMITED}: {{}}}}")
    for listed, warned in (("example.com", True), (LIMITED, False)):
        with mock.patch.object(outbound, "effective", return_value=({listed: ""}, {})):
            assert bool(outbound.limit_warnings(config)) is warned
    assert sandbox._inject_secrets(config) == {}
    path = generate.write_all(
        config, CLAUDE, None, [], git_identity={}, inject_secrets={}
    )
    service = yaml.safe_load(path.read_text())["services"]["claude"]
    assert service["environment"]["AGBOX_INJECT_HOSTS"] == LIMITED
    setup = json.loads(generate.inject_file(config).read_text())
    assert setup["limits"] == {
        LIMITED: {"methods": ["GET", "HEAD"], "allowed": [], "paths": []}
    }
    config.outbound = "open"
    with pytest.raises(AgboxError, match="needs `outbound: strict`"):
        sandbox._inject_secrets(config)


# ---- the secrets, on this machine


def test_a_secret_is_read_as_it_is_colons_and_all(root: Path) -> None:
    config = give(root, RULE)
    entry = config.auth["staff-password"]
    stored = auth_cli.ask_secret("x", ask_hidden=lambda _: PASSWORD, whole=True)
    with mock.patch.object(auth.credentials, "load", return_value=stored):
        assert auth.injected(config, entry) == PASSWORD
    held = cfg.Auth("staff-password", "s", root, reference="op://a/b/c")
    with mock.patch.object(onepassword.OnePassword, "read", return_value=PASSWORD):
        assert auth.injected(config, held) == PASSWORD


def test_a_secret_with_spaces_is_read_and_a_bad_one_named(root: Path) -> None:
    config = give(root, RULE)
    held = cfg.Auth("staff-2fa", "s", root, reference="op://a/b/c")
    link = f"otpauth://totp/Büro Login: me?secret={TOTP_KEY}&issuer=Büro Login"

    def read(value: str, entry: cfg.Auth = held) -> str | None:
        with mock.patch.object(onepassword.OnePassword, "read", return_value=value):
            return auth.injected(config, entry)

    assert read("made up words") == "made up words"
    code = sandbox_inject.Totp(read(link) or "").code(59)
    assert code == sandbox_inject.Totp(TOTP_KEY).code(59)
    with pytest.raises(AgboxError) as refused:
        read("mäde-up")
    assert "`staff-2fa` (op://a/b/c)" in str(refused.value)
    assert "de-up" not in str(refused.value)
    token = cfg.Auth("git", "s", root, reference="op://a/b/git")
    with pytest.raises(AgboxError, match="`git`.*without spaces"):
        read("made up", token)
    with mock.patch.object(auth.credentials.providers, "store") as store:
        auth.credentials.store("x", "x-token:made up", spaces=True)
    store().write.assert_called_once_with("x", "x-token:made up")


def test_secrets_are_read_only_where_the_proxy_can_use_them(root: Path) -> None:
    config = give(root, RULE)
    with mock.patch.object(auth, "injected", side_effect=SECRETS.values()) as read:
        with (
            mock.patch.object(outbound, "reaches", return_value=False),
            pytest.raises(AgboxError, match=r"agbox allow login\.example\.com"),
        ):
            sandbox._inject_secrets(config)
        config.outbound = "open"
        with pytest.raises(AgboxError, match="needs `outbound: strict`"):
            sandbox._inject_secrets(config)
        read.assert_not_called()
        config.outbound = "strict"
        with mock.patch.object(outbound, "reaches", return_value=True):
            assert sandbox._inject_secrets(config) == SECRETS


def test_the_sandbox_gets_no_secret_but_in_the_proxys_file(root: Path) -> None:
    config = give(root, RULE)
    path = generate.write_all(
        config, CLAUDE, None, [], git_identity={}, inject_secrets=SECRETS
    )
    service = yaml.safe_load(path.read_text())["services"]["claude"]
    environment = service["environment"]
    assert environment["AGBOX_INJECT_HOSTS"] == HOST
    # Login pages take six digits there.
    assert environment["AGBOX_SECRET_STAFF_2FA"] == "000000"
    file = generate.inject_file(config)
    assert file.stat().st_mode & 0o777 == 0o600
    holding = [
        p
        for p in config.state_dir.rglob("*")
        if p.is_file() and (PASSWORD in p.read_text() or TOTP_KEY in p.read_text())
    ]
    assert holding == [file]
    with mock.patch.object(sandbox.docker, "running_containers", return_value=[]):
        sandbox.drop_token(config, CLAUDE)
    assert not file.exists()


def test_the_image_gets_what_browsers_need_only_with_rules(root: Path) -> None:
    before = generate.dockerfile(cfg.load(root), CLAUDE, "debian:bookworm-slim")[0]
    after = generate.dockerfile(give(root, RULE), CLAUDE, "debian:bookworm-slim")[0]
    assert "libnss3-tools" not in before
    assert "libnss3-tools" in after


# ---- swapping


@pytest.mark.parametrize(
    ("now", "code"),
    [(59, "94287082"), (1111111109, "07081804"), (20000000000, "65353130")],
)
def test_codes_are_rfc_6238s(now: int, code: str) -> None:
    link = f"otpauth://totp/x?secret={TOTP_KEY}&digits=8"
    assert sandbox_inject.Totp(link).code(now) == code
    assert sandbox_inject.Totp(TOTP_KEY.lower()).code(now) == code[2:]


@pytest.mark.parametrize(
    "text",
    ["not base32!", "", "otpauth://hotp/x?secret=" + TOTP_KEY, "otpauth://totp/x"],
)
def test_what_is_no_2fa_secret_is_refused(text: str) -> None:
    with pytest.raises(ValueError):
        sandbox_inject.Totp(text)


WANTED = {"password": sandbox_inject.Secret("stand-in", PASSWORD)}


def test_only_the_named_field_holding_the_placeholder_is_swapped() -> None:
    body = b"comment=stand-in&password=stand-in&password2=stand-in&x=%ff+a"
    out, swapped = sandbox_inject.swap_body(
        "application/x-www-form-urlencoded; charset=UTF-8", body, WANTED
    )
    assert swapped == [PASSWORD]
    assert out.startswith(b"comment=stand-in&password=p%3Ass")
    assert out.endswith(b"&password2=stand-in&x=%ff+a")
    assert parse_qs(out.decode())["password"] == [PASSWORD]
    for left in (b"password=my+stand-in", b"password=", b"password"):
        assert sandbox_inject.swap_body(sandbox_inject.FORM, left, WANTED) == (left, [])


def test_json_is_swapped_by_its_keys() -> None:
    wanted = {"user.password": WANTED["password"]}
    body = json.dumps({"user": {"password": "stand-in"}, "password": "stand-in"})
    out, swapped = sandbox_inject.swap_body("application/json", body.encode(), wanted)
    assert swapped == [PASSWORD]
    assert json.loads(out) == {"user": {"password": PASSWORD}, "password": "stand-in"}
    for left in (
        b"{not json",
        b'["stand-in"]',
        b'{"user": "stand-in"}',
        b'{"user": {"password": "stand-in", "password": "stand-in"}}',
    ):
        assert sandbox_inject.swap_body("application/json", left, wanted) == (left, [])
    assert sandbox_inject.swap_body("text/plain", body.encode(), wanted)[1] == []


@pytest.mark.parametrize("size", [1, 3, 7, 1000])
def test_a_repeated_secret_is_starred_out_however_it_comes(size: int) -> None:
    secret = sandbox_inject.Secret("x", 'a"b&c d/e')
    answer = b'1 a"b&c d/e 2 a%22b%26c%20d%2Fe 3 a&quot;b&amp;c d/e 4 a\\"b&c d/e 5 a"b'
    masker = sandbox_inject.Masker([secret])
    out = b"".join(
        masker.feed(answer[i : i + size]) for i in range(0, len(answer), size)
    )
    out += masker.end()
    assert len(out) == len(answer)
    assert out.replace(b"*", b"") == b'1  2  3  4  5 a"b'


def test_a_stream_is_not_held_up() -> None:
    masker = sandbox_inject.Masker([sandbox_inject.Secret("x", "secret-made-up")])
    assert masker.feed(b"data: 1\n\n") == b"data: 1\n\n"


# ---- the proxy


@pytest.fixture(scope="module")
def certificates(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if shutil.which("openssl") is None:
        pytest.skip("no openssl")
    folder = tmp_path_factory.mktemp("certificates")
    script = folder / "certificate.sh"
    script.write_text(generate.CERTIFICATE_SH)
    out = folder / "out"
    out.mkdir()
    subprocess.run(["sh", str(script), str(out), HOST], check=True)
    return out


class Site:
    """Stands in for the website: records each request, and repeats its body
    with a session's cookie, as a badly made one would."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str]] = []
        self.chunk = 0  # its answers' chunks; 0: they are not chunked
        self.sock = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            conn, _ = self.sock.accept()
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(65536)
            head, _, body = data.partition(b"\r\n\r\n")
            length = 0
            for line in head.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":")[1])
            while len(body) < length:
                body += conn.recv(65536)
            self.requests.append((head.decode(), body.decode()))
            if self.chunk:
                parts = [
                    body[at : at + self.chunk] for at in range(0, len(body), self.chunk)
                ]
                conn.sendall(
                    b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                    + b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in parts)
                    + b"0\r\n\r\n"
                )
            else:
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nSet-Cookie: session=1\r\n"
                    b"Content-Length: %d\r\n\r\n%s" % (len(body), body)
                )
            conn.close()


@pytest.fixture
def proxy(
    root: Path, tmp_path: Path, certificates: Path
) -> Iterator[tuple[int, Site, Path]]:
    rules = (
        RULE[:-1] + f', {{url: "https://{HOST}/old", query: {{pw: "{{key}}"}}}},'
        f' {{url: "https://{HOST}/api", headers: {{Authorization: "Bearer {{key}}"}},'
        " methods: [GET]}]"
    )
    config = give(root, rules)
    setup = tmp_path / "inject.json"
    setup.write_text(generate.inject_setup(config, {**SECRETS, "key": "key-made-up"}))
    listed = tmp_path / "domains"
    listed.write_text(HOST + "\n")
    site = Site()

    def connect(_: object, __: str) -> socket.socket:
        return socket.create_connection(site.sock.getsockname())

    handler = sandbox_proxy.InjectHandler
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
            sandbox_proxy.Rules(str(listed)),
            create=True,
        ),
        mock.patch.multiple(
            handler,
            sites=sandbox_proxy.inject_sites([HOST]),
            strict=True,
            open_upstream=connect,
        ),
        mock.patch.object(
            handler, "certificate", sandbox_proxy.tools_certificate(), create=True
        ),
    ):
        server = sandbox_proxy.Server(("127.0.0.1", 0), sandbox_proxy.Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server.server_address[1], site, certificates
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


def post(path: str, body: str, more: str = "") -> str:
    return (
        f"POST {path} HTTP/1.1\r\nHost: {HOST}\r\nCookie: a=b\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        f"Accept-Encoding: gzip\r\nContent-Length: {len(body)}\r\n{more}\r\n{body}"
    )


FORM = "user=me&password=agbox:secret:staff-password&otp=000000"


def test_a_login_gets_the_secrets_and_the_client_never_does(
    proxy: tuple[int, Site, Path],
) -> None:
    port, site, certificates = proxy
    with mock.patch.object(sandbox_inject.time, "time", return_value=59):
        answer = call(port, certificates, post(LOGIN + "?session_code=7", FORM))
    [(head, body)] = site.requests
    assert parse_qs(body) == {
        "user": ["me"],
        "password": [PASSWORD],
        "otp": ["287082"],
    }
    assert f"\r\nContent-Length: {len(body)}" in head
    # A login is a session: its cookies pass, both ways.
    assert "\r\nCookie: a=b" in head
    assert "\r\nSet-Cookie: session=1" in answer
    assert "\r\nX-Agbox-Swapped: 2" in answer
    # The site repeated the password: starred out, as it was sent and written.
    assert "gzip" not in head
    assert "user=me&password=***" in answer
    assert "made-up" not in answer


def test_a_chunked_login_is_swapped_too(proxy: tuple[int, Site, Path]) -> None:
    port, site, certificates = proxy
    request = (
        f"POST {LOGIN} HTTP/1.1\r\nTransfer-Encoding: chunked\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
        f"9\r\n{FORM[:9]}\r\n{len(FORM) - 9:x}\r\n{FORM[9:]}\r\n0\r\n\r\n"
    )
    call(port, certificates, request)
    [(head, body)] = site.requests
    assert parse_qs(body)["password"] == [PASSWORD]
    assert "chunked" not in head


@pytest.mark.parametrize("size", [1, 7, 1000])
def test_a_secret_is_starred_out_across_an_answers_chunks(
    proxy: tuple[int, Site, Path], size: int
) -> None:
    port, site, certificates = proxy
    site.chunk = size
    answer = call(port, certificates, post(LOGIN, FORM))
    head, _, body = answer.partition("\r\n\r\n")
    assert head.startswith("HTTP/1.1 200")
    decoder = sandbox_inject.Chunks()
    plain = decoder.feed(body.encode()).decode()
    assert decoder.done
    sent = site.requests[0][1]
    assert len(plain) == len(sent)
    assert "password=***" in plain
    assert "made-up" not in plain


def test_no_header_leads_a_swapped_request_elsewhere_or_cuts_the_answer(
    proxy: tuple[int, Site, Path],
) -> None:
    port, site, certificates = proxy
    more = "X-Original-URL: /notes\r\nX-HTTP-Method-Override: PUT\r\n"
    call(port, certificates, post(LOGIN, FORM, more + "Range: bytes=9-\r\n"))
    call(port, certificates, post("/notes", "", "Range: bytes=9-\r\n"))
    for head, _ in site.requests:
        assert "X-Original-URL" not in head
        assert "Override" not in head
        assert "Range" not in head


@pytest.mark.parametrize(
    "path", ["/", LOGIN + "/more", "/realms/dev", "/comments?next=" + LOGIN]
)
def test_any_other_address_gets_the_placeholder(
    proxy: tuple[int, Site, Path], path: str
) -> None:
    port, site, certificates = proxy
    answer = call(port, certificates, post(path, FORM))
    assert site.requests[0][1] == FORM
    assert "X-Agbox-Swapped" not in answer


def test_the_query_is_swapped_only_by_its_own_rule(
    proxy: tuple[int, Site, Path],
) -> None:
    port, site, certificates = proxy
    for path, name in (("/old", "pw"), ("/old", "q"), (LOGIN, "password")):
        call(
            port,
            certificates,
            f"GET {path}?{name}=agbox:secret:key HTTP/1.1\r\n\r\n",
        )
    lines = [head.split("\r\n")[0] for head, _ in site.requests]
    assert lines == [
        "GET /old?pw=key-made-up HTTP/1.1",
        "GET /old?q=agbox:secret:key HTTP/1.1",
        f"GET {LOGIN}?password=agbox:secret:key HTTP/1.1",
    ]


def test_a_header_is_set_at_and_below_its_address(
    proxy: tuple[int, Site, Path],
) -> None:
    port, site, certificates = proxy
    for path in ("/api/v1", "/apis"):
        call(
            port,
            certificates,
            f"GET {path} HTTP/1.1\r\nAuthorization: mine\r\nCookie: a=b\r\n\r\n",
        )
    (under, _), (beside, _) = site.requests
    assert "\r\nAuthorization: Bearer key-made-up" in under
    assert "mine" not in under
    assert "Cookie" not in under
    assert "\r\nAuthorization: mine" in beside
    refused = call(port, certificates, post("/api/v1", ""))
    assert refused.startswith("HTTP/1.1 405")
    for path in ("/x/../api", "/x/%2e%2e/api"):
        answer = call(port, certificates, f"GET {path} HTTP/1.1\r\n\r\n")
        assert answer.startswith("HTTP/1.1 403")


@pytest.fixture
def limited(proxy: tuple[int, Site, Path]) -> tuple[int, Site, Path]:
    """The proxy, its site limited to GET, its login and POST /token."""
    site = sandbox_proxy.InjectHandler.sites[HOST]
    site.limit = sandbox_inject.Limit(["GET"], [("POST", "/token"), ("POST", LOGIN)])
    return proxy


@pytest.mark.parametrize(
    ("line", "passes"),
    [
        ("GET /orders?id=1", True),
        ("OPTIONS /orders", True),
        ("POST /token?x=1", True),
        ("HEAD /orders", False),
        ("POST /orders", False),
        ("POST /token/more", False),
        ("POST /token%2Fmore", False),
        ("POST //token", False),
        ("PUT /token", False),
        ("DELETE /orders", False),
        ("get /orders", False),
    ],
)
def test_only_what_a_limit_passes_reaches_the_site(
    limited: tuple[int, Site, Path], line: str, passes: bool
) -> None:
    port, site, certificates = limited
    answer = call(
        port,
        certificates,
        f"{line} HTTP/1.1\r\nX-HTTP-Method-Override: DELETE\r\n"
        "Cookie: a=b\r\nContent-Length: 0\r\n\r\n",
    )
    assert bool(site.requests) is passes
    assert answer.startswith("HTTP/1.1 200" if passes else "HTTP/1.1 405")
    if passes:
        assert "Override" not in site.requests[0][0]
        assert "\r\nCookie: a=b" in site.requests[0][0]


@pytest.mark.parametrize(
    ("address", "passing", "refused"),
    [
        ("/a/*/c", ["/a/5/c", "/a/%35/c"], ["/a/c", "/a//c", "/a/5/6/c", "/a/5%2F6/c"]),
        ("/a/v*", ["/a/v", "/a/v1.0"], ["/a/x", "/a/v1/b"]),
        ("/a/**", ["/a/", "/a/b/c"], ["/a", "/ab", "/b/a/c"]),
        ("/a.b/*", ["/a.b/c"], ["/axb/c"]),
        ("~/a/[0-9]+", ["/a/5"], ["/a/x", "/a/5/b", "/x/a/5"]),
        ("/a", ["/a", "/%61"], ["/a/", "/A", "/a/b"]),
        ("=/a/*", ["/a/*"], ["/a/b"]),
        # What a server may take for another path.
        ("/a/**", [], ["/a/../b", "/a/%2e%2e/b", "/a/..;/b", "/a/..", "/a/./b"]),
        ("~/a/.*", [], ["/a/%252e%252e/b", "/a/..%5Cb", "/a/%0d%0ab"]),
    ],
)
def test_which_paths_an_address_of_a_limit_is(
    address: str, passing: list[str], refused: list[str]
) -> None:
    limit = sandbox_inject.Limit([], [("POST", address)])
    assert [p for p in passing + refused if limit.passes("POST", p)] == passing
    assert not any(limit.passes("PUT", p) for p in passing)


def test_only_the_listed_paths_are_reached() -> None:
    limit = sandbox_inject.Limit(["GET"], [("POST", "/login")], ["/shop/**"])
    for method in ("GET", "OPTIONS"):
        assert limit.passes(method, "/shop/a")
        assert not limit.passes(method, "/admin")
    assert limit.passes("POST", "/login")
    assert limit.passes("OPTIONS", "/login")
    assert not limit.passes("GET", "/login")
    assert not limit.passes("POST", "/shop/a")
    refusal = sandbox_proxy.limit_refusal(limit, HOST, "GET")
    assert "the addresses its `paths` list" in refusal


def test_a_limits_paths_reach_the_proxy(root: Path) -> None:
    config = limit(
        root,
        f"{{{LIMITED}: {{paths: ['/shop/**'], allow: ['POST ~/a/[0-9]+']}}}}",
    )
    assert config.limited[LIMITED] == cfg.Limit(
        ("GET", "HEAD"), (("POST", "~/a/[0-9]+"),), ("/shop/**",)
    )
    setup = config.state_dir / "inject.json"
    setup.parent.mkdir(parents=True, exist_ok=True)
    setup.write_text(generate.inject_setup(config, {}))
    with mock.patch.object(sandbox_proxy, "INJECT_SETUP", str(setup)):
        passes = sandbox_proxy.inject_sites([LIMITED])[LIMITED].limit.passes
    assert passes("GET", "/shop/a")
    assert passes("POST", "/a/5")
    assert not passes("GET", "/a/5")


def test_a_limited_sites_login_works(limited: tuple[int, Site, Path]) -> None:
    port, site, certificates = limited
    call(port, certificates, post(LOGIN, FORM))
    assert parse_qs(site.requests[0][1])["password"] == [PASSWORD]


@pytest.mark.parametrize(
    "request_line",
    [
        f"CONNECT {HOST}:80 HTTP/1.1",
        f"CONNECT {HOST}:22 HTTP/1.1",
        f"CONNECT api.{HOST}:443 HTTP/1.1",
        f"CONNECT a.b.{HOST}.:443 HTTP/1.1",
        f"GET http://api.{HOST}/ HTTP/1.1",
        f"POST http://{HOST}/orders HTTP/1.1",
        f"POST http://{HOST.upper()}./orders HTTP/1.1",
    ],
)
def test_nothing_goes_round_a_limit(
    limited: tuple[int, Site, Path], request_line: str
) -> None:
    status = "405" if request_line.startswith("POST") else "403"
    port, _, _ = limited
    with (
        mock.patch.object(
            sandbox_proxy.socket, "create_connection", wraps=socket.create_connection
        ) as made,
        socket.socket() as sock,
    ):
        sock.connect(("127.0.0.1", port))
        sock.settimeout(5)
        sock.sendall(f"{request_line}\r\n\r\n".encode())
        answer = sock.recv(65536).decode()
    assert answer.startswith(f"HTTP/1.1 {status}")
    assert "security.limits: " in answer
    made.assert_not_called()


@pytest.mark.parametrize(
    "request_head",
    [
        # A lenient server ends a line, and the request, at a lone LF.
        f"GET http://{HOST}/ HTTP/1.1\r\nX: a\n\nPOST /orders HTTP/1.1\nHost: {HOST}",
        f"GET http://{HOST}/ HTTP/1.1\nX-HTTP-Method: DELETE",
        f"GET http://{HOST}/ HTTP/1.1\r\nX-HTTP-Method-Override : DELETE",
        f"GET http://{HOST}/ HTTP/1.1\r\nContent-Length: 1_0",
    ],
)
def test_no_second_request_or_method_hides_in_a_plain_one(
    limited: tuple[int, Site, Path], request_head: str
) -> None:
    port, _, _ = limited
    with (
        mock.patch.object(
            sandbox_proxy.socket, "create_connection", wraps=socket.create_connection
        ) as made,
        socket.socket() as sock,
    ):
        sock.connect(("127.0.0.1", port))
        sock.settimeout(5)
        sock.sendall(f"{request_head}\r\n\r\n".encode())
        answer = sock.recv(65536).decode()
    assert answer.startswith("HTTP/1.1 400")
    made.assert_not_called()


def test_a_host_another_setting_names_is_under_the_limit_above_it() -> None:
    limit = sandbox_inject.Limit(["GET"], [])
    top = sandbox_proxy.Site("example.com", [], [], limit)
    login = sandbox_proxy.Site("login.example.com", [], [])
    own = sandbox_proxy.Site(
        "api.example.com", [], [], sandbox_inject.Limit(["POST"], [])
    )
    sites = {site.host: site for site in (top, login, own)}
    tools = {"tool.example.com": mock.Mock()}
    with (
        mock.patch.object(sandbox_proxy.InjectHandler, "sites", sites),
        mock.patch.object(sandbox_proxy.ToolHandler, "tools", tools),
    ):
        for host in ("example.com", login.host, "tool.example.com"):
            assert sandbox_proxy.limit_over(host) is limit
        assert sandbox_proxy.limit_over("a.tool.example.com") is limit
        assert sandbox_proxy.limit_over(own.host) is own.limit
        assert sandbox_proxy.limit_over("example.org") is None


def test_without_a_secret_answers_pass_as_they_are(
    limited: tuple[int, Site, Path],
) -> None:
    port, site, certificates = limited
    rules = sandbox_proxy.InjectHandler.sites[HOST]
    rules.rules, rules.secrets = (), ()
    call(
        port,
        certificates,
        "GET / HTTP/1.1\r\nAccept-Encoding: br\r\nRange: bytes=0-1\r\n\r\n",
    )
    assert re.search(
        "Accept-Encoding: br\r\n.*Range: bytes=0-1", site.requests[0][0], re.S
    )


# ---- passwords made for new names

MASTER = "master-made-up-for-these-tests"
CREATED_RULE = (
    f'[{{url: "https://{HOST}{LOGIN}", fields: {{password: '
    '["{staff-password}", "{created}"], again: "{created}"}}]'
)


def test_a_made_password_never_changes_and_passes_a_sites_rules() -> None:
    made = sandbox_inject.created_password
    assert made(MASTER, "Anna7") == made(MASTER, "Anna7")
    passwords = [made(MASTER, f"user{n}") for n in range(50)]
    passwords += [made(MASTER, "Anna7"), made(MASTER, "anna7"), made("x", "Anna7")]
    assert len(set(passwords)) == len(passwords)
    for password in passwords:
        assert re.fullmatch(r"[A-Z][a-z][0-9][!@#$][A-Za-z0-9]{16}", password)
    with pytest.raises(ValueError, match="shorter than"):
        sandbox_inject.Creator("short", ())


def test_only_a_new_name_gets_a_password() -> None:
    creator = sandbox_inject.Creator(MASTER, ["staff-password"])
    assert creator.replaces("agbox:secret:Anna7") == creator.password("Anna7")
    for text in (
        "agbox:secret:staff-password",
        "agbox:secret:Staff-Password",
        "agbox:secret:",
        "agbox:secret:a b",
        "Anna7",
    ):
        assert creator.replaces(text) is None
    for number in range(sandbox_inject.CREATED_KEPT + 5):
        creator.replaces(f"agbox:secret:u{number}")
    assert len(creator.secrets()) == sandbox_inject.CREATED_KEPT


def test_the_master_is_one_of_yours_or_agboxs_own(root: Path) -> None:
    config = give(root, CREATED_RULE)
    assert config.inject_names == ["staff-password", "master"]
    assert "AGBOX_SECRET_MASTER" not in config.tool_environment
    stored: dict[str, str] = {"auth:x": "x"}
    with (
        mock.patch.object(outbound, "reaches", return_value=True),
        mock.patch.object(auth.credentials, "load", stored.get),
        mock.patch.object(auth.credentials, "store", stored.__setitem__),
    ):
        stored[config.auth["staff-password"].token_name] = f"x:{PASSWORD}"
        first = sandbox._inject_secrets(config)
        assert sandbox._inject_secrets(config) == first
        assert len(first["master"]) >= 40
        stored[config.auth["master"].token_name] = "x:short"
        with pytest.raises(AgboxError, match="shorter than"):
            sandbox._inject_secrets(config)
    setup = json.loads(generate.inject_setup(config, first))
    assert set(setup["secrets"]) == {"staff-password"}
    assert setup["created"]["master"] == first["master"]
    assert "AGBOX_SECRET_MASTER" not in generate.inject_environment(config, first)


@pytest.mark.parametrize(
    ("rules", "message"),
    [
        ('[{url: "https://a.example.com/", fields: {p: "{master}"}}]', "no site"),
        ('[{url: "https://a.example.com/", query: {p: "{created}"}}]', "alone"),
        ('[{url: "https://a.example.com/", headers: {X: "{created}"}}]', "alone"),
        ('[{url: "https://a.example.com/", fields: {p: []}}]', "empty list"),
    ],
)
def test_made_passwords_go_into_fields_alone(
    root: Path, rules: str, message: str
) -> None:
    with pytest.raises(cfg.ConfigError, match=message):
        give(root, rules)


def test_the_master_is_for_nothing_else(root: Path) -> None:
    edit_config(root, "  key:\n", "  master:\n")
    edit_config(root, "  api_tokens: {}\n", "  api_tokens: {a.b.com: {auth: master}}\n")
    with pytest.raises(cfg.ConfigError, match="anything else"):
        give(root, CREATED_RULE)


def test_a_new_user_registers_and_logs_in(
    proxy: tuple[int, Site, Path], root: Path, tmp_path: Path
) -> None:
    port, site, certificates = proxy
    edit_config(root, RULE[:-1], CREATED_RULE[:-1])
    config = cfg.load(root)
    (tmp_path / "inject.json").write_text(
        generate.inject_setup(config, {**SECRETS, "key": "k-made-up", "master": MASTER})
    )
    sandbox_proxy.InjectHandler.sites = sandbox_proxy.inject_sites([HOST])
    new = "password=agbox:secret:Anna7&again=agbox%3Asecret%3AAnna7&bio=agbox:secret:Z"
    answer = call(port, certificates, post(LOGIN, new))
    password = sandbox_inject.created_password(MASTER, "Anna7")
    assert parse_qs(site.requests[0][1]) == {
        "password": [password],
        "again": [password],
        "bio": ["agbox:secret:Z"],
    }
    assert "\r\nX-Agbox-Swapped: 2" in answer
    assert "\r\nX-Agbox-Created: 2" in answer
    # The site repeats it, now and on another page: starred out.
    assert "password=***" in answer
    assert password[4:] not in answer
    later = call(port, certificates, post("/notes", f"again={password}"))
    assert password not in later
    stored = call(
        port, certificates, post(LOGIN, "password=agbox:secret:staff-password")
    )
    assert parse_qs(site.requests[2][1])["password"] == [PASSWORD]
    assert "X-Agbox-Created" not in stored
    # A stored secret's name is never made one for, nor is any elsewhere.
    for path, body in (
        (LOGIN, "again=agbox:secret:staff-password"),
        ("/notes", new),
    ):
        site.requests.clear()
        call(port, certificates, post(path, body))
        assert site.requests[0][1] == body


def test_your_machine_shows_a_made_password(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(AgboxError, match="no field"):
        auth_cli.command(["show", "Anna7"], root)
    give(root, CREATED_RULE)
    with mock.patch.object(auth, "injected", return_value=MASTER):
        assert auth_cli.command(["show", "Anna7"], root) == 0
        shown = capsys.readouterr().out
        assert shown == sandbox_inject.created_password(MASTER, "Anna7") + "\n"
        for name in ("staff-password", "a b"):
            with pytest.raises(AgboxError, match="no password is made"):
                auth_cli.command(["show", name], root)
    with (
        mock.patch.object(auth, "injected", return_value=None),
        pytest.raises(AgboxError, match="first start"),
    ):
        auth_cli.command(["show", "Anna7"], root)


def test_missing_secrets_stop_the_proxy_without_showing_any(tmp_path: Path) -> None:
    setup = tmp_path / "inject.json"
    with mock.patch.object(sandbox_proxy, "INJECT_SETUP", str(setup)):
        with pytest.raises(SystemExit):
            sandbox_proxy.inject_sites([HOST])
        secret = {"placeholder": "x", "value": "not-base32-made-up", "totp": True}
        setup.write_text(
            json.dumps(
                {
                    "secrets": {"a": secret},
                    "rules": [],
                    "limits": {},
                    "created": None,
                    "mailboxes": {},
                }
            )
        )
        with pytest.raises(SystemExit) as stopped:
            sandbox_proxy.inject_sites([HOST])
    assert "made-up" not in str(stopped.value)
