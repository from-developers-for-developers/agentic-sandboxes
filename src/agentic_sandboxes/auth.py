# SPDX-License-Identifier: GPL-3.0-or-later
"""`auth:` entries: where each token comes from, on this machine.

An entry names a token, never its secret: `token: stored`, kept in the
Keychain (elsewhere ~/.config/agbox) and set with `agbox auth set NAME`, or
`token: "op://vault/item/field"`, read from a password manager (1Password;
see `providers/`) at each start. agbox's proxy adds it to git requests
(`git.access`), to remote MCP servers' calls (`agent.mcp`'s `auth:`) and to
command-line tools' (`security.api_tokens`), and puts it where
`security.inject` says.
"""

from __future__ import annotations

import secrets
import string
from collections.abc import Iterable
from urllib.parse import quote

from . import credentials, gitrepos, providers, sandbox_inject
from .config import INJECT_MASTER, Auth, Config
from .errors import AgboxError
from .providers import PasswordManager


def token(entry: Auth) -> str | None:
    """A `token:` entry's "user:token": stored (None when it isn't), or read
    from its password manager now (stopping when it can't be)."""
    if entry.reference is None:
        return credentials.load(entry.token_name)
    secret = _read(entry, entry.reference)
    if entry.user is None:
        # The field's "user:token", or a token alone.
        return secret if ":" in secret else f"{gitrepos.DEFAULT_USER}:{secret}"
    user = entry.user
    if providers.manager_of(user) is not None:
        user = _read(entry, user)
    return f"{user}:{secret}"


def injected(config: Config, entry: Auth) -> str | None:
    """A secret of security.inject by itself, whatever signs it holds: one
    used elsewhere too is "user:token" there, and its token here."""
    if entry.reference is not None and config.only_injected(entry.name):
        return _read(entry, entry.reference, whole=True)
    secret = token(entry)
    return None if secret is None else secret.partition(":")[2]


def new_master(entry: Auth) -> str:
    """Make and store what security.inject makes passwords from."""
    secret = secrets.token_urlsafe(32)
    credentials.store(entry.token_name, f"{gitrepos.DEFAULT_USER}:{secret}")
    return secret


def _read(entry: Auth, reference: str, whole: bool = False) -> str:
    """`whole`: a secret as it is (a password, a 2FA link), spaces and all."""
    manager = providers.manager_of(reference)
    assert manager is not None  # config checked it
    secret = manager.read(reference)
    if whole and sandbox_inject.is_totp(secret):
        # Its account's name, which no code needs, may hold any letter.
        secret = quote(secret, safe=string.punctuation + " ")
    try:
        return credentials.checked(secret, spaces=whole)
    except AgboxError as error:
        # Which one, never what it holds.
        raise AgboxError(f"auth: `{entry.name}` ({reference}): {error}") from None


def read_ahead(entries: Iterable[Auth]) -> None:
    """Have each password manager read the entries' references at once, for
    token() to find."""
    found: dict[PasswordManager, list[str]] = {}
    for entry in entries:
        for reference in (entry.reference, entry.user):
            manager = providers.manager_of(reference)
            if manager is not None and reference is not None:
                found.setdefault(manager, []).append(reference)
    for manager, references in found.items():
        manager.read_ahead(references)


def token_alone(config: Config, name: str, remotes: Iterable[gitrepos.Remote]) -> bool:
    """Whether `auth: NAME` needs no user name: it goes only to remotes of
    hosts that take any name with a token (gitrepos.TOKEN_ALONE), and to
    command-line tools' hosts that get the token by itself."""
    servers, tools = config.auth_uses(name)
    if servers or any(t.send == "basic" for t in tools):
        return False
    named = {remote for remote, used in config.git_access.items() if used == name}
    hosts = {r.repo.host if r.repo else "" for r in remotes if r.name in named}
    return bool(hosts or tools) and hosts <= gitrepos.TOKEN_ALONE


MCP_HOW_TO_GET = (
    "best one allowed only what the MCP server needs (read-only where you can); "
    "sent as Basic, it goes with your user name there (often your email), "
    "with `send: bearer` alone"
)


TOOL_HOW_TO_GET = (
    "best a fine-grained one, for this project alone and allowed only what the "
    "agent should do there: it can do all the token can"
)


MASTER_HOW_TO_GET = (
    "a long random text (a password manager can make one) that security.inject "
    "makes new passwords from; another one makes other passwords, and the "
    "accounts registered so far can't be logged in to"
)


INJECT_HOW_TO_GET = (
    "the secret alone, as security.inject's requests need it (a password, a key, "
    "or a 2FA secret: its otpauth:// link), best of an account made for tests"
)


def how_to_get(config: Config, name: str) -> str:
    """What kind of token to give `auth: NAME`, by what uses it."""
    if name in config.git_access.values():
        return gitrepos.HOW_TO_GET
    servers, tools = config.auth_uses(name)
    if servers:
        return MCP_HOW_TO_GET
    if tools:
        return TOOL_HOW_TO_GET
    if name == INJECT_MASTER and config.creates:
        return MASTER_HOW_TO_GET
    if config.only_injected(name):
        return INJECT_HOW_TO_GET
    return "best one allowed only what it is used for"
