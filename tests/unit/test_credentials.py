# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import stat
import subprocess
from collections.abc import Callable
from unittest import mock

import pytest

from agentic_sandboxes import credentials
from agentic_sandboxes.config import config_home
from agentic_sandboxes.errors import AgboxError
from agentic_sandboxes.providers.keychain import Keychain


@pytest.fixture
def no_keychain() -> object:
    with mock.patch.object(Keychain, "available", return_value=False):
        yield


@pytest.mark.usefixtures("no_keychain")
def test_without_a_keychain_the_token_is_a_file_only_you_can_read() -> None:
    assert credentials.load("claude") is None
    credentials.store("claude", "  sk-ant-oat01-abc\n")
    path = config_home() / "credentials" / "claude"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert credentials.load("claude") == "sk-ant-oat01-abc"
    assert credentials.clear("claude") is True
    assert credentials.load("claude") is None
    assert credentials.clear("claude") is False


@pytest.mark.parametrize("token", ["", "   ", "two words", "a\nb", "tök"])
def test_a_token_is_one_line_without_spaces(token: str) -> None:
    with pytest.raises(AgboxError):
        credentials.checked(token)


def test_a_password_may_hold_spaces_alone_besides() -> None:
    assert credentials.checked(" two  words ", spaces=True) == "two  words"
    for token in ("", "  ", "a\nb", "a\tb", "tök"):
        with pytest.raises(AgboxError):
            credentials.checked(token, spaces=True)


def test_on_macos_the_keychain_keeps_it() -> None:
    calls: list[list[str]] = []

    def run(args: list[str], **_: object) -> subprocess.CompletedProcess:
        calls.append(args)
        out = "sk-ant-oat01-abc\n" if args[1] == "find-generic-password" else ""
        return subprocess.CompletedProcess(args, 0, out, "")

    with (
        mock.patch.object(Keychain, "available", return_value=True),
        mock.patch("subprocess.run", side_effect=run),
    ):
        credentials.store("claude", "sk-ant-oat01-abc")
        assert credentials.load("claude") == "sk-ant-oat01-abc"
        assert credentials.clear("claude") is True
    assert [c[:2] for c in calls] == [
        ["security", "add-generic-password"],
        ["security", "find-generic-password"],
        ["security", "delete-generic-password"],
    ]
    assert all(c[c.index("-s") :][:4] == ["-s", "agbox", "-a", "claude"] for c in calls)
    assert not (config_home() / "credentials").exists()


def test_a_keychain_refusal_is_reported() -> None:
    failed = subprocess.CompletedProcess([], 45, "", "User canceled")
    with (
        mock.patch.object(Keychain, "available", return_value=True),
        mock.patch("subprocess.run", return_value=failed),
        pytest.raises(AgboxError, match="User canceled"),
    ):
        credentials.store("claude", "sk-ant-oat01-abc")


# `security`'s exit status is the low byte of the Keychain's OSStatus.
NOT_FOUND = 44  # errSecItemNotFound, -25300
REFUSALS = [
    (36, "User interaction is not allowed."),  # locked, with no one to ask
    (51, "The user name or passphrase you entered is not correct."),
    (128, "User canceled the operation."),  # its dialog closed
]


def _security(code: int, stderr: str) -> mock.MagicMock:
    return mock.MagicMock(
        return_value=subprocess.CompletedProcess([], code, "made-up-secret\n", stderr)
    )


def test_an_entry_the_keychain_has_not_is_none() -> None:
    with (
        mock.patch.object(Keychain, "available", return_value=True),
        mock.patch("subprocess.run", _security(NOT_FOUND, "could not be found")),
    ):
        assert credentials.load("claude") is None
        assert credentials.clear("claude") is False


@pytest.mark.parametrize(("code", "reason"), REFUSALS)
@pytest.mark.parametrize("action", [credentials.load, credentials.clear])
def test_a_refused_entry_is_not_a_missing_one(
    action: Callable[[str], object], code: int, reason: str
) -> None:
    with (
        mock.patch.object(Keychain, "available", return_value=True),
        mock.patch("subprocess.run", _security(code, reason)),
        pytest.raises(AgboxError, match="Keychain") as stopped,
    ):
        action("claude")
    message = str(stopped.value)
    assert "claude" in message and "try again" in message
    assert "made-up-secret" not in message


def test_an_empty_answer_of_the_keychain_is_not_a_missing_entry() -> None:
    answer = subprocess.CompletedProcess([], 0, "\n", "")
    with (
        mock.patch.object(Keychain, "available", return_value=True),
        mock.patch("subprocess.run", return_value=answer),
        pytest.raises(AgboxError, match="Keychain"),
    ):
        credentials.load("claude")


@pytest.mark.usefixtures("no_keychain")
def test_a_start_needs_a_stored_token_of_a_known_kind(tmp_path: object) -> None:
    from agentic_sandboxes import config as cfg
    from agentic_sandboxes.agents import CLAUDE
    from agentic_sandboxes.cli import sandbox
    from tests.helpers import project

    config = cfg.load(project(tmp_path))  # type: ignore[arg-type]
    with pytest.raises(AgboxError, match="agbox token setup"):
        sandbox._token(config, CLAUDE)
    credentials.store("claude", "made-up-token")
    with pytest.raises(AgboxError, match="not a subscription token"):
        sandbox._token(config, CLAUDE)
    credentials.store("claude", "sk-ant-oat01-abc")
    assert sandbox._token(config, CLAUDE) == "sk-ant-oat01-abc"
    credentials.store("claude", "sk-ant-api03-abc")
    assert sandbox._token(config, CLAUDE) == "sk-ant-api03-abc"
