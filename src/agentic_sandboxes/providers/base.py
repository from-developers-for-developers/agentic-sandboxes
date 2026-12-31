# SPDX-License-Identifier: GPL-3.0-or-later
"""The contracts of what keeps your tokens on this machine.

Every provider reads a token by its key. Beyond that there are two kinds:

- a Store keeps agbox's own tokens by name, where nothing else is asked of
  you: `token: stored`, and the agent's. One is used per machine;
- a PasswordManager is yours, with items you choose from or add to; the
  settings hold a reference (`token: "op://vault/item/field"`), read at each
  start and never stored by agbox. Any number may be used at once.

What holds for all of them: a token is never an argument other users could
see, nor in an error; "there is none" is told apart from "it can't be read",
which is an AgboxError saying what to do. The rest of agbox knows these
contracts alone: the providers there are, and which one is used, is said in
`providers/__init__.py`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, TypeGuard

from .. import private
from ..config import config_home


class Provider(ABC):
    name: ClassVar[str]  # as written in a command and a path: lower case, no space
    title: ClassVar[str]  # as shown

    @abstractmethod
    def available(self) -> bool:
        """Whether it is used on this machine. Asks for no secret."""

    @abstractmethod
    def read(self, key: str) -> str | None:
        """The token at `key`; None only when there is none."""


class Store(Provider):
    """Keeps agbox's tokens under names agbox gives them."""

    @abstractmethod
    def write(self, key: str, token: str) -> None:
        """Keep `token` (credentials.checked) at `key`, in place of another."""

    @abstractmethod
    def remove(self, key: str) -> bool:
        """Remove the token at `key`; whether there was one."""


@dataclass(frozen=True)
class Item:
    """An item of a password manager, by name: nothing of what it holds."""

    id: str
    title: str


@dataclass(frozen=True)
class Field:
    """A field of an item that has a value: its name and reference, never the
    value."""

    label: str
    reference: str
    concealed: bool  # hidden there, as passwords and tokens are


@dataclass(frozen=True)
class Account:
    """An account of its own agbox can read a password manager with, in place
    of yours: its token is stored on this machine (`agbox auth NAME set`)."""

    stored_as: str  # in the Store: a name no agent's or `auth` entry's can be
    title: str
    how_to_get: str
    # What `agbox auth` says is read how: with it, without it, and once it is
    # stored or removed.
    with_it: str
    without_it: str
    stored: str
    removed: str


class PasswordManager(Provider):
    """Yours: agbox reads what you point it at, and adds an item when you ask."""

    place: ClassVar[str]  # what holds the items there: "Vault", "Folder"
    setup: ClassVar[str]  # how to get what `ready` needs
    reference_form: ClassVar[str]  # a reference, for example; is_reference takes it
    user_form: ClassVar[str]  # one of a user name
    reference_note: ClassVar[str]  # what a reference may be made of
    account: ClassVar[Account | None] = None

    @abstractmethod
    def ready(self) -> bool:
        """Whether agbox can ask it: its command is installed."""

    @abstractmethod
    def is_reference(self, text: object) -> TypeGuard[str]:
        """Whether `text` is a reference of this one's. No two may take the
        same; checked by its form alone, asking nothing."""

    @abstractmethod
    def read(self, key: str) -> str:
        """The value at a reference; an AgboxError when it can't be read."""

    def read_ahead(self, references: Iterable[str]) -> None:
        """Before a start reads several: get them at once, for `read` to find,
        when that saves asking for each. Nothing by default."""

    @abstractmethod
    def items(self, place: str) -> list[Item]:
        """The items of a place, by title."""

    @abstractmethod
    def fields(self, place: str, item: Item) -> list[Field]:
        """The fields of an item that hold something."""

    @abstractmethod
    def create(self, place: str, title: str, token: str, user: str = "") -> str:
        """Add an item with `token` (and `user`); the token's reference."""

    def last_place(self) -> str:
        """The place `agbox init` used last, to propose again; "" for none."""
        try:
            text = self._place_file().read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            return ""
        return text if text.isprintable() else ""

    def remember_place(self, place: str) -> None:
        private.write(self._place_file(), place + "\n")

    def _place_file(self) -> Path:
        return config_home() / self.name / "vault"
