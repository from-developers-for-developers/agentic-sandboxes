# SPDX-License-Identifier: GPL-3.0-or-later
"""SSH agents and keys on this machine, as `agbox init` offers them."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import sshkeys

ED25519 = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtra2tra2tra2tra2tra2tra2tra2tra2tra2tra2tr"
)


@pytest.fixture
def home(monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A home folder short enough for Unix sockets on macOS."""
    path = Path(tempfile.mkdtemp(prefix="agb", dir="/tmp"))
    monkeypatch.setenv("HOME", str(path))
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    yield path
    shutil.rmtree(path, ignore_errors=True)


def listen(path: Path) -> socket.socket:
    path.parent.mkdir(parents=True, exist_ok=True)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    return server


def test_public_keys_are_read_and_other_lines_skipped() -> None:
    keys = sshkeys.parse_lines(
        f"{ED25519} me@laptop\nThe agent has no identities.\nssh-ed25519 broken\n"
    )
    assert [(k.line, k.comment) for k in keys] == [(ED25519, "me@laptop")]
    assert keys[0].fingerprint.startswith("SHA256:")


@pytest.mark.real_ssh_keys
def test_agents_are_found_by_their_sockets_the_usual_one_first(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    onepassword = listen(home / ".1password/agent.sock")
    usual = listen(home / "agent.sock")
    (home / ".bitwarden-ssh-agent.sock").write_text("not a socket")
    monkeypatch.setenv("SSH_AUTH_SOCK", str(home / "agent.sock"))
    try:
        with mock.patch.object(sshkeys, "identity_agent", return_value=None):
            found = sshkeys.agents()
        assert [(a.name, a.usual) for a in found] == [
            (sshkeys.YOUR_AGENT, True),
            (sshkeys.ONEPASSWORD, False),
        ]
        # 1Password as IdentityAgent: it is the usual one, named as itself.
        with mock.patch.object(
            sshkeys, "identity_agent", return_value="~/.1password/agent.sock"
        ):
            found = sshkeys.agents()
        assert [(a.name, a.usual, a.from_env) for a in found] == [
            (sshkeys.ONEPASSWORD, True, False),
            (sshkeys.YOUR_AGENT, False, True),
        ]
        # An IdentityAgent that isn't running: ssh (and agbox) use none.
        with mock.patch.object(sshkeys, "identity_agent", return_value="~/gone"):
            found = sshkeys.agents()
        assert not any(a.usual for a in found)
    finally:
        onepassword.close()
        usual.close()


@pytest.mark.real_ssh_keys
def test_key_files_are_the_pub_files_in_ssh(home: Path) -> None:
    ssh = home / ".ssh"
    ssh.mkdir()
    (ssh / "id_work.pub").write_text(f"{ED25519} work\n")
    (ssh / "notes.pub").write_text("not a key\n")
    (ssh / "id_work").write_text("private")
    assert [(p.name, k.comment) for p, k in sshkeys.key_files()] == [
        ("id_work.pub", "work")
    ]


@pytest.mark.real_ssh_keys
def test_an_agent_that_does_not_answer_holds_no_keys(home: Path) -> None:
    agent = sshkeys.Agent(sshkeys.YOUR_AGENT, home / "gone.sock", True)
    with mock.patch.object(
        subprocess, "run", side_effect=subprocess.TimeoutExpired("ssh-add", 5)
    ):
        assert sshkeys.agent_keys(agent) == []
    done = subprocess.CompletedProcess([], 0, stdout=f"{ED25519} k\n")
    with mock.patch.object(subprocess, "run", return_value=done) as run:
        assert [k.comment for k in sshkeys.agent_keys(agent)] == ["k"]
    assert run.call_args.kwargs["env"]["SSH_AUTH_SOCK"] == str(home / "gone.sock")


def test_the_public_key_of_a_new_1password_item_is_read() -> None:
    item = {"fields": [{"id": "public_key", "label": "public key", "value": ED25519}]}
    key = sshkeys.onepassword_public_key(json.dumps(item))
    assert key is not None and key.line == ED25519
    assert sshkeys.onepassword_public_key("{}") is None
    assert sshkeys.onepassword_public_key("not json") is None


def test_a_new_key_file_gets_an_unused_safe_name(tmp_path: Path) -> None:
    assert sshkeys.new_key_path("my app!", tmp_path) == tmp_path / "agbox-my-app"
    (tmp_path / "agbox-my-app.pub").write_text("")
    assert sshkeys.new_key_path("my app!", tmp_path) == tmp_path / "agbox-my-app-2"


def test_a_dotted_name_checks_its_own_pub_file(tmp_path: Path) -> None:
    # Another project's key, agbox-my.pub, is no reason to look further; an
    # existing agbox-my.app.pub (without its private key) is.
    (tmp_path / "agbox-my.pub").write_text("")
    assert sshkeys.new_key_path("my.app", tmp_path) == tmp_path / "agbox-my.app"
    (tmp_path / "agbox-my.app.pub").write_text("")
    assert sshkeys.new_key_path("my.app", tmp_path) == tmp_path / "agbox-my.app-2"


def test_ssh_keygen_makes_a_key_file(tmp_path: Path) -> None:
    if not shutil.which("ssh-keygen"):
        pytest.skip("no ssh-keygen")
    # No terminal: an empty passphrase, given on the command line instead.
    real = subprocess.run

    def keygen(args: list[str], **kwargs: object) -> subprocess.CompletedProcess:
        return real([*args, "-N", ""], **kwargs)  # type: ignore[call-overload,no-any-return]

    with mock.patch.object(subprocess, "run", side_effect=keygen):
        key = sshkeys.create_file(tmp_path / "ssh/agbox-x", "agbox x")
    assert key.comment == "agbox x"
    assert key.line.startswith("ssh-ed25519 ")
    assert (tmp_path / "ssh/agbox-x").is_file()
