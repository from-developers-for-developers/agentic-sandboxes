# SPDX-License-Identifier: GPL-3.0-or-later
"""ssh_agent: the host side (keys, socket, compose) and the filter that runs
in the sandbox."""

from __future__ import annotations

import ast
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import config as cfg
from agentic_sandboxes import generate, sshagent
from agentic_sandboxes import sandbox_ssh_agent as filt
from agentic_sandboxes.agents import CLAUDE
from tests.helpers import commit, project

needs_ssh_keygen = pytest.mark.skipif(
    shutil.which("ssh-keygen") is None, reason="needs ssh-keygen"
)


def _string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _blob(name: bytes) -> bytes:
    """A key blob: its type, then some key material."""
    return _string(b"ssh-ed25519") + _string(name * 32)


ALLOWED = _blob(b"a")
OTHER = _blob(b"b")


@pytest.fixture
def short_dir() -> Iterator[Path]:
    """Unix socket paths are short on macOS: pytest's tmp_path is too long."""
    path = Path(tempfile.mkdtemp(prefix="agb", dir="/tmp"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


class FakeAgent:
    """The host's agent: two keys, signs anything, records every request."""

    def __init__(self, path: Path) -> None:
        self.requests: list[int] = []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(path))
        self.server.listen(8)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            with conn:
                while True:
                    message = filt.read_message(conn)
                    if message is None:
                        break
                    self.requests.append(message[0])
                    conn.sendall(filt.frame(self._reply(message)))

    @staticmethod
    def _reply(message: bytes) -> bytes:
        if message[0] == filt.REQUEST_IDENTITIES:
            keys = _string(ALLOWED) + _string(b"deploy") + _string(OTHER)
            keys += _string(b"personal")
            return bytes([filt.IDENTITIES_ANSWER]) + struct.pack(">I", 2) + keys
        if message[0] == filt.SIGN_REQUEST:
            return bytes([14]) + _string(b"signature")
        return bytes([6])  # success: the filter must never let these through


@pytest.fixture
def agent_socket(short_dir: Path) -> Iterator[tuple[Path, FakeAgent]]:
    upstream = short_dir / "up"
    fake = FakeAgent(upstream)
    listen = short_dir / "in"
    allowed = frozenset([filt.fingerprint(ALLOWED)])
    threading.Thread(
        target=filt.serve, args=(str(upstream), str(listen), allowed), daemon=True
    ).start()
    assert filt.wait(str(listen)) == 0
    yield listen, fake
    fake.server.close()


def ask(listen: Path, message: bytes) -> bytes | None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(str(listen))
        conn.sendall(filt.frame(message))
        return filt.read_message(conn)


# ---- the filter in the sandbox


def test_only_allowed_keys_are_listed(agent_socket: tuple[Path, FakeAgent]) -> None:
    listen, _ = agent_socket
    reply = ask(listen, bytes([filt.REQUEST_IDENTITIES]))
    assert reply is not None
    assert reply[0] == filt.IDENTITIES_ANSWER
    assert struct.unpack(">I", reply[1:5]) == (1,)
    assert ALLOWED in reply
    assert OTHER not in reply
    assert b"personal" not in reply


def test_signing_with_an_allowed_key_is_passed_on(
    agent_socket: tuple[Path, FakeAgent],
) -> None:
    listen, fake = agent_socket
    request = bytes([filt.SIGN_REQUEST]) + _string(ALLOWED) + _string(b"data")
    assert ask(listen, request + struct.pack(">I", 0)) == bytes([14]) + _string(
        b"signature"
    )
    assert fake.requests == [filt.SIGN_REQUEST]


def test_signing_with_another_key_never_reaches_the_agent(
    agent_socket: tuple[Path, FakeAgent],
) -> None:
    listen, fake = agent_socket
    request = bytes([filt.SIGN_REQUEST]) + _string(OTHER) + _string(b"data")
    assert ask(listen, request + struct.pack(">I", 0)) == bytes([filt.FAILURE])
    assert ask(listen, bytes([filt.SIGN_REQUEST]) + b"\x00\x00") == bytes(
        [filt.FAILURE]
    )
    assert fake.requests == []


@pytest.mark.parametrize(
    "kind",
    [
        17,  # add identity
        18,  # remove identity
        19,  # remove all identities
        22,  # lock
        23,  # unlock
        25,  # add identity with constraints
        27,  # extension (session-bind@openssh.com, …)
        1,  # protocol 1 requests
    ],
)
def test_every_other_request_is_refused_without_asking_the_agent(
    agent_socket: tuple[Path, FakeAgent], kind: int
) -> None:
    listen, fake = agent_socket
    assert ask(listen, bytes([kind]) + _string(b"x")) == bytes([filt.FAILURE])
    assert fake.requests == []


def test_an_oversized_message_closes_the_connection(
    agent_socket: tuple[Path, FakeAgent],
) -> None:
    listen, fake = agent_socket
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(str(listen))
        conn.sendall(struct.pack(">I", filt.MAX_MESSAGE + 1) + b"\x0b")
        try:
            answer = conn.recv(16)
        except ConnectionResetError:
            # The filter closes without reading the byte after the header;
            # Linux resets such a connection, macOS ends it cleanly.
            answer = b""
        assert answer == b""
    assert fake.requests == []


def test_a_malformed_identities_answer_lists_nothing() -> None:
    allowed = frozenset([filt.fingerprint(ALLOWED)])
    truncated = bytes([filt.IDENTITIES_ANSWER]) + struct.pack(">I", 3)
    with pytest.raises(ValueError):
        filt.filter_identities(truncated + _string(ALLOWED), allowed)
    assert filt.filter_identities(bytes([filt.FAILURE]), allowed) == bytes(
        [filt.FAILURE]
    )


def test_the_filter_stays_valid_python_3_7() -> None:
    source = Path(filt.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 7))
    lines = source.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.With) and len(node.items) > 1:
            head = lines[node.lineno - 1].strip()
            assert not head.startswith("with ("), f"line {node.lineno}: {head}"
        assert not isinstance(node, ast.NamedExpr), f"line {node.lineno}"


# ---- keys and the socket on the host


@pytest.fixture
def keypair(short_dir: Path) -> tuple[Path, str]:
    """A real ed25519 key pair and its fingerprint as ssh-keygen prints it."""
    if shutil.which("ssh-keygen") is None:
        pytest.skip("needs ssh-keygen")
    key = short_dir / "deploy"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True
    )
    out = subprocess.run(
        ["ssh-keygen", "-l", "-E", "sha256", "-f", f"{key}.pub"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return Path(f"{key}.pub"), out.split()[1]


def test_identity_agent_is_read_from_ssh_g(monkeypatch: pytest.MonkeyPatch) -> None:
    def ssh_g(out: str) -> Any:
        return mock.patch.object(
            sshagent.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 0, stdout=out),
        )

    with ssh_g('user me\nidentityagent "/x/agent.sock"\n'):
        assert sshagent.identity_agent() == "/x/agent.sock"
    with ssh_g("identityagent none\n"):
        assert sshagent.identity_agent() is None
    monkeypatch.setenv("SSH_AUTH_SOCK", "/from/env")
    with ssh_g("identityagent SSH_AUTH_SOCK\n"):
        assert sshagent.identity_agent() == "/from/env"


# ---- the generated files


def test_without_ssh_keys_nothing_is_mounted_or_passed(tmp_path: Path) -> None:
    config = cfg.load(commit(project(tmp_path)))
    text, _ = generate.dockerfile(config, CLAUDE, "debian:bookworm-slim")
    path = generate.write_all(config, CLAUDE, dockerfile_text=text, networks=[])
    service = yaml.safe_load(path.read_text())["services"]["claude"]
    assert "SSH_AUTH_SOCK" not in service["environment"]
    assert all(v["target"] != sshagent.UPSTREAM_TARGET for v in service["volumes"])


def test_the_entrypoint_starts_the_filter_before_dropping_to_the_agent() -> None:
    script = generate.ENTRYPOINT_SH
    assert "@SSH_AGENT" not in script
    root_part = script[script.index('if [ "$(id -u)" = 0 ]') :]
    root_part = root_part[: root_part.index("exec setpriv")]
    assert "start_ssh_agent" in root_part
    assert "--bounding-set=-all,+dac_override" in script
    assert 'chmod 700 "$upstream_dir"' in script
