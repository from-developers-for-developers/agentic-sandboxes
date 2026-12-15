# SPDX-License-Identifier: GPL-3.0-or-later
"""SSH agents and keys on this machine, as `agbox init` offers them."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import onepassword, sshkeys
from tests.helpers import public_key

ED25519 = public_key(b"k")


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


# ---- 1Password: the vault a new key goes to, and whether its agent serves it

# Reading agent.toml needs tomllib (3.11); on 3.10 nothing in it is known.
TOMLLIB = pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib is 3.11's")
PERSONAL = onepassword.Vault("p1", "Personal")
AGBOX = onepassword.Vault("a1", "agbox")


def _agent_toml(home: Path, text: str) -> None:
    path = home / ".config/1Password/ssh/agent.toml"
    path.parent.mkdir(parents=True)
    path.write_text(text, encoding="utf-8")


@TOMLLIB
@pytest.mark.parametrize(
    ("text", "personal", "agbox", "partial"),
    [
        # No file: the agent serves the Private/Personal vault alone.
        (None, True, False, False),
        ('[[ssh-keys]]\nvault = "Personal"\n', True, False, False),
        (
            '# mine\n[[ssh-keys]]\nvault = "agbox"\n\n'
            '[[ssh-keys]]\nvault = "Personal"\n',
            True,
            True,
            False,
        ),
        # A vault named by its ID.
        ('[[ssh-keys]]\nvault = "a1"\n', False, True, False),
        # One item of a vault: not the whole vault.
        ('[[ssh-keys]]\nitem = "deploy"\nvault = "agbox"\n', False, False, True),
        ('[[ssh-keys]]\nitem = "deploy"\n', False, False, True),
        # An account alone: not taken as any whole vault; with a vault, it says
        # whose vault that is.
        ('[[ssh-keys]]\naccount = "Work"\n', False, False, True),
        ('[[ssh-keys]]\nvault = "agbox"\naccount = "Work"\n', False, True, False),
        # The same entries as an array of inline tables.
        ('ssh-keys = [{ vault = "agbox" }]\n', False, True, False),
    ],
)
def test_agent_toml_says_which_vaults_1password_serves(
    home: Path,
    monkeypatch: pytest.MonkeyPatch,
    text: str | None,
    personal: bool,
    agbox: bool,
    partial: bool,
) -> None:
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    if text is not None:
        _agent_toml(home, text)
    toml = sshkeys.agent_toml()
    assert toml.path == home / ".config/1Password/ssh/agent.toml"
    assert toml.exists == (text is not None)
    assert toml.problem == ""
    assert (toml.serves(PERSONAL), toml.serves(AGBOX)) == (personal, agbox)
    assert toml.partial == partial


@TOMLLIB
@pytest.mark.parametrize(
    "text",
    ['[[ssh-keys]\nvault = "agbox"\n', 'ssh-keys = "agbox"\n', "ssh-keys = [1]\n"],
)
def test_a_broken_agent_toml_says_nothing_of_any_vault(
    home: Path, monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    _agent_toml(home, text)
    toml = sshkeys.agent_toml()
    assert toml.problem
    assert toml.serves(PERSONAL) is None
    assert toml.serves(AGBOX) is None


@TOMLLIB
def test_agent_toml_is_read_where_1password_reads_it(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = home / "xdg"
    mine = xdg / "1Password/ssh/agent.toml"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    # XDG_CONFIG_HOME set: its folder, whether or not a file is there.
    assert sshkeys.agent_toml_path() == mine
    assert sshkeys.agent_toml() == sshkeys.AgentToml(mine, exists=False)
    mine.parent.mkdir(parents=True)
    mine.write_text('[[ssh-keys]]\nvault = "agbox"\n', encoding="utf-8")
    assert sshkeys.agent_toml().vaults == ("agbox",)
    # ~/.config's too, the same: no doubt which one is read.
    _agent_toml(home, '[[ssh-keys]]\nvault = "agbox"\n')
    assert sshkeys.agent_toml().vaults == ("agbox",)
    # Different, or only ~/.config's: the app may not see XDG_CONFIG_HOME,
    # so which one 1Password reads isn't known.
    mine.write_text('[[ssh-keys]]\nvault = "Personal"\n', encoding="utf-8")
    toml = sshkeys.agent_toml()
    assert "differ" in toml.problem
    assert toml.serves(PERSONAL) is None
    mine.unlink()
    toml = sshkeys.agent_toml()
    assert toml.problem.startswith(f"isn't there, but {home}/.config/")
    assert toml.serves(AGBOX) is None
    # Not set: ~/.config's alone.
    monkeypatch.delenv("XDG_CONFIG_HOME")
    assert sshkeys.agent_toml_path() == home / ".config/1Password/ssh/agent.toml"
    assert sshkeys.agent_toml().vaults == ("agbox",)


@pytest.mark.parametrize(
    ("vault", "built_in"),
    [
        # By type, where op reports it: a renamed built-in vault too, and
        # never a shared one that happens to be named Private.
        (onepassword.Vault("v", "Mine", "PERSONAL"), True),
        (onepassword.Vault("v", "Private", "USER_CREATED"), False),
        (onepassword.Vault("v", "Private", "EVERYONE"), False),
        # No type, or one agbox doesn't know: by name.
        (onepassword.Vault("v", "Private"), True),
        (onepassword.Vault("v", "Employee", "EMPLOYEE"), True),
        (onepassword.Vault("v", "Shared"), False),
    ],
)
def test_the_vault_served_without_agent_toml_is_the_built_in_one(
    home: Path,
    monkeypatch: pytest.MonkeyPatch,
    vault: onepassword.Vault,
    built_in: bool,
) -> None:
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    assert sshkeys.is_built_in(vault) == built_in
    assert sshkeys.agent_toml().serves(vault) == built_in


def test_a_new_1password_key_goes_to_the_vault_chosen() -> None:
    item = {
        "vault": {"id": "a1", "name": "agbox"},
        "fields": [{"id": "public_key", "label": "public key", "value": ED25519}],
    }
    done = subprocess.CompletedProcess([], 0, stdout=json.dumps(item))
    with mock.patch.object(subprocess, "run", return_value=done) as run:
        key, vault = sshkeys.create_in_onepassword("agbox: app", "a1")
    assert "--vault=a1" in run.call_args.args[0]
    assert (key.line, vault) == (ED25519, "agbox")
    with mock.patch.object(subprocess, "run", return_value=done) as run:
        sshkeys.create_in_onepassword("agbox: app")
    assert not any(a.startswith("--vault") for a in run.call_args.args[0])
    assert sshkeys.onepassword_vault_name("{}") == ""


def test_whether_the_agent_serves_a_new_key_is_asked_a_few_times(
    home: Path,
) -> None:
    agent = sshkeys.Agent(sshkeys.ONEPASSWORD, home / "op.sock", False)
    new = sshkeys.parse_lines(ED25519)[0]
    other = sshkeys.parse_lines(public_key(b"o"))[0]
    with (
        mock.patch.object(sshkeys, "agent_keys", side_effect=[[other], [other, new]]),
        mock.patch("time.sleep") as sleep,
    ):
        assert sshkeys.serves_key(agent, new.fingerprint) is True
    assert sleep.call_count == 1
    with (
        mock.patch.object(sshkeys, "agent_keys", return_value=[other]) as keys,
        mock.patch("time.sleep"),
    ):
        assert sshkeys.serves_key(agent, new.fingerprint) is False
    assert keys.call_count == sshkeys.SERVE_TRIES
    # It listed nothing at all: locked, or not answering; it can't be told.
    with (
        mock.patch.object(sshkeys, "agent_keys", return_value=[]),
        mock.patch("time.sleep"),
    ):
        assert sshkeys.serves_key(agent, new.fingerprint) is None


def test_on_python_3_10_an_agent_toml_is_not_read(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    with mock.patch.object(sys, "version_info", (3, 10, 0)):
        # No file needs no reading: Personal is served.
        assert sshkeys.agent_toml().serves(PERSONAL) is True
        _agent_toml(home, '[[ssh-keys]]\nvault = "agbox"\n')
        toml = sshkeys.agent_toml()
    assert toml.problem == "reading it needs Python 3.11"
    assert toml.serves(AGBOX) is None


def test_a_hanging_agent_is_not_asked_past_the_deadline(home: Path) -> None:
    agent = sshkeys.Agent(sshkeys.ONEPASSWORD, home / "op.sock", False)
    clock = iter([0.0, 6.0, 12.0, 18.0])  # each listing takes its 5 s timeout
    with (
        mock.patch.object(sshkeys, "agent_keys", return_value=[]) as keys,
        mock.patch("time.monotonic", side_effect=lambda: next(clock)),
        mock.patch("time.sleep"),
    ):
        assert sshkeys.serves_key(agent, "SHA256:x") is None
    assert keys.call_count == 2
