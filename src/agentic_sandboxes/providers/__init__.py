# SPDX-License-Identifier: GPL-3.0-or-later
"""The providers of tokens there are, and which one is used.

To add one: a module here with a class that fulfils base.Store or
base.PasswordManager, and its line in STORES or MANAGERS below. Settings,
starts, `agbox init` and `agbox auth` take it from there;
tests/unit/test_providers.py holds every one listed to the contract.
"""

from __future__ import annotations

from .base import Account, Field, Item, PasswordManager, Provider, Store
from .keychain import Keychain
from .onepassword import OnePassword
from .privatefile import PrivateFile

__all__ = [
    "MANAGERS",
    "STORES",
    "Account",
    "Field",
    "Item",
    "PasswordManager",
    "Provider",
    "Store",
    "manager",
    "manager_of",
    "store",
]

# The first available one is this machine's; the last always is.
STORES: tuple[Store, ...] = (Keychain(), PrivateFile())


def store() -> Store:
    """Where this machine keeps agbox's own tokens."""
    return next(found for found in STORES if found.available())


# Offered in this order. Each is given the store, for its own account's token.
MANAGERS: tuple[PasswordManager, ...] = (OnePassword(store),)


def manager(name: str) -> PasswordManager | None:
    """The password manager called `name` in a command."""
    return next((found for found in MANAGERS if found.name == name), None)


def manager_of(reference: object) -> PasswordManager | None:
    """The password manager whose reference this is; None: nobody's."""
    return next((found for found in MANAGERS if found.is_reference(reference)), None)
