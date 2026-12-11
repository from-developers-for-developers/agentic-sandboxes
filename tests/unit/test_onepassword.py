# SPDX-License-Identifier: GPL-3.0-or-later
"""`token: "op://…"`: a token read from 1Password at each start."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import auth, onepassword
from agentic_sandboxes import config as cfg
from agentic_sandboxes.errors import AgboxError
from tests.helpers import edit_config, project


@pytest.fixture(autouse=True)
def _fresh() -> None:
    onepassword._read.clear()


def _op(values: dict[str, str]) -> mock.MagicMock:
    def run(argv: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        reference = argv[-1]
        if reference in values:
            return subprocess.CompletedProcess(argv, 0, values[reference], "")
        return subprocess.CompletedProcess(argv, 1, "", "[ERROR] isn't an item\n")

    return mock.MagicMock(side_effect=run)


def _entry(tmp_path: Path, text: str) -> cfg.Auth:
    root = project(tmp_path)
    edit_config(root, "auth: {}\n", "auth:\n  atl:\n" + text)
    return cfg.load(root).auth["atl"]


@pytest.mark.parametrize(
    ("text", "values", "expected"),
    [
        # The field holds user:token.
        (
            "    token: 'op://V/Atl/credential'\n",
            {"op://V/Atl/credential": "me@x.com:t1"},
            "me@x.com:t1",
        ),
        # A token alone: the default user name, as `agbox auth set` gives it.
        (
            "    token: 'op://V/Atl/credential'\n",
            {"op://V/Atl/credential": "t1"},
            "x-token-auth:t1",
        ),
        # `user:` as a text, or from the item too.
        (
            "    token: 'op://V/Atl/credential'\n    user: me@x.com\n",
            {"op://V/Atl/credential": "t1"},
            "me@x.com:t1",
        ),
        (
            "    token: 'op://V/Atl/credential'\n    user: 'op://V/Atl/username'\n",
            {"op://V/Atl/credential": "t1", "op://V/Atl/username": "me@x.com"},
            "me@x.com:t1",
        ),
    ],
)
def test_a_1password_token_is_read_at_each_start(
    tmp_path: Path, text: str, values: dict[str, str], expected: str
) -> None:
    entry = _entry(tmp_path, text)
    assert entry.token and entry.op == "op://V/Atl/credential"
    run = _op(values)
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", run),
    ):
        assert auth.token(entry) == expected
        assert auth.token(entry) == expected
    # One read per reference in a run: one approval serves a whole start.
    assert run.call_count == len(values)
    assert run.call_args_list[0].args[0][:3] == [
        "/usr/local/bin/op",
        "read",
        "--no-newline",
    ]


def test_an_entry_writes_itself_back_as_it_was(tmp_path: Path) -> None:
    entry = _entry(tmp_path, "    token: 'op://V/Atl/credential'\n    user: me@x.com\n")
    assert entry.written == {"token": "op://V/Atl/credential", "user": "me@x.com"}
    assert cfg.Auth("a", "s", tmp_path, token=True).written == {"token": "stored"}


def test_without_the_1password_cli_it_says_how_to_get_it(tmp_path: Path) -> None:
    entry = _entry(tmp_path, "    token: 'op://V/Atl/credential'\n")
    with (
        mock.patch("shutil.which", return_value=None),
        pytest.raises(AgboxError, match="brew install 1password-cli"),
    ):
        auth.token(entry)


def test_an_unreadable_reference_stops_with_1passwords_reason(tmp_path: Path) -> None:
    entry = _entry(tmp_path, "    token: 'op://V/Atl/credential'\n")
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run", _op({})),
        pytest.raises(
            AgboxError, match=r"couldn't read it \(\[ERROR\] isn't an item\)"
        ),
    ):
        auth.token(entry)


def test_an_unanswered_approval_stops(tmp_path: Path) -> None:
    entry = _entry(tmp_path, "    token: 'op://V/Atl/credential'\n")
    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch(
            "subprocess.run", side_effect=subprocess.TimeoutExpired(["op"], 120)
        ),
        pytest.raises(AgboxError, match="approve the request in the 1Password app"),
    ):
        auth.token(entry)


def test_agbox_auth_neither_stores_nor_reads_a_1password_token(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes.cli import auth as auth_cli

    root = project(tmp_path)
    edit_config(
        root, "auth: {}\n", "auth:\n  atl:\n    token: 'op://V/Atl/credential'\n"
    )
    with pytest.raises(AgboxError, match="read from 1Password .* change it there"):
        auth_cli.command(["set", "atl"], root)
    with mock.patch("subprocess.run") as run:
        auth_cli.command([], root)
    run.assert_not_called()  # no approval asked for a status
    assert (
        "atl: token, read from 1Password (op://V/Atl/credential)"
        in capsys.readouterr().out
    )


@pytest.mark.parametrize(
    "text",
    ["op://V/Atl/credential", "op://My Vault/Atl Token/section/credential"],
)
def test_secret_references(text: str) -> None:
    assert onepassword.is_reference(text)


@pytest.mark.parametrize(
    "text",
    [
        "op://V/Atl",
        "op://V/Atl/a/b/c",
        "op:///Atl/x",
        "https://V/Atl/x",
        "op://V/Atl token (work)/credential",
        "op://V/ Atl/credential",
        3,
    ],
)
def test_not_secret_references(text: object) -> None:
    assert not onepassword.is_reference(text)


def test_a_name_1password_refuses_is_refused_in_the_settings(tmp_path: Path) -> None:
    root = project(tmp_path)
    edit_config(
        root, "auth: {}\n", "auth:\n  atl:\n    token: 'op://V/Atl (work)/credential'\n"
    )
    with pytest.raises(cfg.ConfigError, match="the item's ID"):
        cfg.load(root)
