# SPDX-License-Identifier: GPL-3.0-or-later
"""The agent's own credential, kept on this machine and out of the sandbox.

The agent never holds its login: it gets a placeholder, and agbox's proxy in
the sandbox, running as a user of its own, swaps the real token in on the way
to the agent's API. The token is kept in this machine's store
(`providers.store`: the macOS Keychain or, elsewhere, a file only you can read
under ~/.config/agbox); at each start agbox copies it to its state folder
(outside the project, also only yours), from where it is mounted into a folder
only root can enter in the sandbox, and removed again once no sandbox of the
folder runs.
"""

from __future__ import annotations

from . import providers
from .errors import AgboxError


def checked(token: str, spaces: bool = False) -> str:
    """The token as stored: one line of printable text, without spaces unless
    `spaces` (a password may hold some)."""
    token = token.strip()
    if not token:
        raise AgboxError("no token given")
    plain = token.replace(" ", "") if spaces else token
    if any(c.isspace() or not c.isprintable() or not c.isascii() for c in plain):
        raise AgboxError(
            "it must be one line of letters without accents, digits and signs"
            + ("" if spaces else ", without spaces")
        )
    return token


def store(name: str, token: str, spaces: bool = False) -> None:
    providers.store().write(name, checked(token, spaces))


def load(name: str) -> str | None:
    """The stored token; None only when there is none."""
    return providers.store().read(name)


def clear(name: str) -> bool:
    """Remove the stored token; whether there was one."""
    return providers.store().remove(name)
