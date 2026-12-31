# SPDX-License-Identifier: GPL-3.0-or-later
"""The contract every token provider fulfils (providers/base.py), and that a
password manager added to the list is all the rest of agbox needs."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import TypeGuard
from unittest import mock

import pytest

from agentic_sandboxes import auth, credentials, gitrepos, providers, wizard
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.cli import auth as auth_cli
from agentic_sandboxes.cli import initialization
from agentic_sandboxes.errors import AgboxError, ConfigError
from agentic_sandboxes.providers import (
    Account,
    Field,
    Item,
    PasswordManager,
    Provider,
    Store,
    keychain,
)
from agentic_sandboxes.providers.keychain import Keychain
from tests.helpers import ScriptedUI, edit_config, project


class FakeSecurity:
    """macOS's `security`, keeping what it is given."""

    def __init__(self) -> None:
        self.kept: dict[str, str] = {}

    def __call__(
        self, argv: list[str], **_: object
    ) -> subprocess.CompletedProcess[str]:
        command, key = argv[1], argv[argv.index("-a") + 1]
        if command == "add-generic-password":
            self.kept[key] = argv[argv.index("-w") + 1]
        elif key not in self.kept:
            return subprocess.CompletedProcess(argv, keychain.NOT_FOUND, "", "none")
        elif command == "delete-generic-password":
            del self.kept[key]
        else:
            return subprocess.CompletedProcess(argv, 0, self.kept[key] + "\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")


class PassBox(PasswordManager):
    """A made-up password manager, in memory: all it takes to add one."""

    name = "passbox"
    title = "PassBox"
    place = "Folder"
    setup = "install PassBox's command"
    reference_form = "pb://folder/item"
    user_form = "pb://folder/item-user"
    reference_note = "lower-case letters and `-`"
    account = Account(
        stored_as="passbox-robot",
        title="PassBox robot account",
        how_to_get="the token of a PassBox robot",
        with_it="pb:// tokens are read by the robot",
        without_it="pb:// tokens are read as you",
        stored="pb:// tokens are now read by the robot",
        removed="pb:// tokens are read as you again",
    )

    def __init__(self) -> None:
        self.held: dict[str, str] = {}
        self.ahead: list[list[str]] = []

    def available(self) -> bool:
        return True

    def ready(self) -> bool:
        return True

    def is_reference(self, text: object) -> TypeGuard[str]:
        form = r"pb://[a-z-]+/[a-z-]+"
        return isinstance(text, str) and re.fullmatch(form, text) is not None

    def read(self, key: str) -> str:
        if key not in self.held:
            raise AgboxError(f"{key}: PassBox has none")
        return self.held[key]

    def read_ahead(self, references: Iterable[str]) -> None:
        self.ahead.append(list(references))

    def items(self, place: str) -> list[Item]:
        found = (key.split("/") for key in self.held)
        return [Item(name, name) for *_, folder, name in found if folder == place]

    def fields(self, place: str, item: Item) -> list[Field]:
        return [Field("password", f"pb://{place}/{item.id}", True)]

    def create(self, place: str, title: str, token: str, user: str = "") -> str:
        reference = f"pb://{place}/made-now"
        self.held[reference] = token
        return reference


@pytest.fixture
def passbox() -> Iterator[PassBox]:
    """PassBox added after the password managers there are."""
    added = PassBox()
    with mock.patch.object(providers, "MANAGERS", (*providers.MANAGERS, added)):
        yield added


# ---- the contract

each_store = pytest.mark.parametrize("store", providers.STORES, ids=lambda s: s.name)
each_manager = pytest.mark.parametrize(
    "manager", [*providers.MANAGERS, PassBox()], ids=lambda m: m.name
)


@each_store
def test_a_store_gives_back_what_it_was_given(store: Store) -> None:
    with mock.patch("subprocess.run", side_effect=FakeSecurity()):
        assert store.read("claude") is None
        assert store.remove("claude") is False
        store.write("claude", "made-up-1")
        store.write("auth:global:bb", "me:made-up-2")
        store.write("claude", "made-up-3")  # in place of the first
        assert store.read("claude") == "made-up-3"
        assert store.read("auth:global:bb") == "me:made-up-2"
        assert store.remove("claude") is True
        assert store.read("claude") is None
        assert store.read("auth:global:bb") == "me:made-up-2"


def test_the_first_available_store_is_used_and_there_always_is_one() -> None:
    assert providers.store() is providers.STORES[-1]  # no Keychain in tests
    with mock.patch.object(Keychain, "available", return_value=True):
        assert providers.store() is providers.STORES[0]


def test_providers_are_told_apart_by_name() -> None:
    every: list[Provider] = [*providers.STORES, *providers.MANAGERS]
    names = [provider.name for provider in every]
    assert len(set(names)) == len(names)
    # Written as a command's word and a folder.
    assert all(re.fullmatch(r"[a-z0-9-]+", name) for name in names)
    assert not set(names) & set(auth_cli.ACTIONS)
    assert all(provider.title for provider in every)


@each_manager
def test_a_manager_knows_its_own_references_alone(manager: PasswordManager) -> None:
    assert manager.is_reference(manager.reference_form)
    assert manager.is_reference(manager.user_form)
    for other in (cfg.TOKEN_STORED, "", "me@example.com", "made-up-token", None, 3):
        assert not manager.is_reference(other)
    others = [m for m in [*providers.MANAGERS, PassBox()] if m.name != manager.name]
    for other_manager in others:
        assert not manager.is_reference(other_manager.reference_form)


@each_manager
def test_a_managers_account_is_kept_under_a_name_of_its_own(
    manager: PasswordManager,
) -> None:
    if manager.account is None:
        return
    assert manager.account.stored_as not in AGENTS
    assert ":" not in manager.account.stored_as  # as an `auth` entry's has


@each_manager
def test_the_place_used_last_is_remembered(manager: PasswordManager) -> None:
    assert manager.last_place() == ""
    manager.remember_place("Dev")
    assert manager.last_place() == "Dev"


# ---- adding one


def test_settings_and_starts_read_an_added_manager(
    tmp_path: Path, passbox: PassBox
) -> None:
    root = project(tmp_path)
    edit_config(
        root,
        "auth: {}\n",
        "auth:\n  one:\n    token: 'pb://work/git'\n    user: 'pb://work/git-user'\n"
        "  two:\n    token: 'op://V/A/x'\n",
    )
    config = cfg.load(root)
    one, two = config.auth["one"], config.auth["two"]
    assert providers.manager_of(two.reference) is providers.manager("1password")
    passbox.held = {"pb://work/git": "made-up", "pb://work/git-user": "me"}
    auth.read_ahead([one, two])  # each manager is given its own
    assert passbox.ahead == [["pb://work/git", "pb://work/git-user"]]
    assert auth.token(one) == "me:made-up"


def test_refused_settings_name_every_manager(tmp_path: Path, passbox: PassBox) -> None:
    root = project(tmp_path)
    edit_config(root, "auth: {}\n", "auth:\n  one:\n    token: 'xx://work/git'\n")
    with pytest.raises(ConfigError) as refused:
        cfg.load(root)
    for manager in providers.MANAGERS:
        assert manager.title in str(refused.value)
        assert manager.reference_form in str(refused.value)


def test_agbox_auth_keeps_an_added_managers_account(
    tmp_path: Path, passbox: PassBox, capsys: pytest.CaptureFixture[str]
) -> None:
    with mock.patch("sys.stdin") as stdin:
        stdin.isatty.return_value = False
        stdin.readline.return_value = "made-up-robot\n"
        assert auth_cli.command(["passbox", "set"], tmp_path) == 0
    assert credentials.load("passbox-robot") == "made-up-robot"
    assert auth_cli.command(["passbox"], tmp_path) == 0
    assert auth_cli.command(["passbox", "clear"], tmp_path) == 0
    assert credentials.load("passbox-robot") is None
    said = capsys.readouterr().out
    assert "made-up-robot" not in said
    assert "pb:// tokens are read by the robot" in said
    with pytest.raises(AgboxError, match=r"1password \[set \| clear\] \| passbox"):
        auth_cli.command(["passbox", "show"], tmp_path)


def test_init_offers_an_added_manager_beside_the_others(passbox: PassBox) -> None:
    passbox.held = {"pb://work/git": "made-up"}
    menus: list[list[str]] = []

    def last_but_two(options: list[str]) -> int:
        """PassBox's items: before its new item, and this machine."""
        menus.append(options)
        return len(options) - 3

    ui = ScriptedUI(last_but_two, "work", 0, 0)
    remote = gitrepos.remote("origin", "https://github.com/me/app.git")
    answers = wizard.Answers(
        agents=["claude"], git=[wizard.GitChoice(remote, token=True)]
    )
    first = providers.MANAGERS[0]
    with mock.patch.object(type(first), "available", return_value=True):
        initialization._set_up_git(ui, answers)  # type: ignore[arg-type]
    assert [option.split("  ")[0] for option in menus[0]] == [
        *[first.title] * 2,
        *["PassBox"] * 2,
        "This machine",
    ]
    assert list(answers.auth.values()) == [{"token": "pb://work/git"}]
    assert passbox.last_place() == "work"
    assert ("text", "Folder to look in (its name; empty: back)") in ui.asked
