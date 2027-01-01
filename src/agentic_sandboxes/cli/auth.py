# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox auth`: the credentials of `auth:` in agbox.yaml (and your global
settings), as they are on this machine.

  agbox auth                each entry: whether its token is stored
  agbox auth set NAME       store a `token: stored` entry's token
  agbox auth clear NAME     remove it
  agbox auth show NAME      the password security.inject made for a new name
  agbox auth 1password [set|clear]
                            the 1Password service account `op://` tokens
                            are read with, in place of the 1Password app
"""

from __future__ import annotations

import getpass
import sys
from collections.abc import Callable
from pathlib import Path

from .. import auth, credentials, gitrepos, projects, providers, sandbox_inject
from .. import config as cfg
from ..errors import AgboxError
from ..providers import Account

ACTIONS = ("set", "clear", "show")


def _usage() -> AgboxError:
    accounts = "".join(
        f" | {m.name} [set | clear]" for m in providers.MANAGERS if m.account
    )
    return AgboxError(
        f"usage: agbox auth [set NAME | clear NAME | show NAME{accounts}]"
    )


def command(words: list[str], start: Path) -> int:
    manager = providers.manager(words[0]) if words else None
    if manager is not None and manager.account is not None:
        return _account(manager.account, words[1:])
    config = cfg.find(start)
    if not words:
        return _status(config)
    action, names = words[0], words[1:]
    if action not in ACTIONS or len(names) != 1:
        raise _usage()
    if action == "show":
        return _show(config, names[0])
    entry = config.auth.get(names[0])
    if entry is None:
        raise AgboxError(
            f"`{names[0]}` is not in auth ({', '.join(config.auth) or 'none'})"
        )
    if entry.reference is not None:
        raise AgboxError(
            f"`{entry.name}`'s token is read from {_from(entry)} at each "
            "start: change it there"
        )
    if action == "clear":
        if credentials.clear(entry.token_name):
            print(f"agbox: removed the token of `{entry.name}`")
        else:
            print(f"agbox: no token of `{entry.name}` was stored")
        return 0
    if sys.stdin.isatty():
        print(
            f"agbox: the token of `{entry.name}`: {auth.how_to_get(config, entry.name)}"
        )
        whole = config.only_injected(entry.name)
        alone = whole or auth.token_alone(config, entry.name, projects.remotes(config))
        secret = ask_secret(entry.name, alone=alone, whole=whole)
    elif config.only_injected(entry.name):
        secret = whole_secret(sys.stdin.readline())
    else:  # "user:token", or a token alone
        secret = secret_line(sys.stdin.readline())
    if secret is None:
        raise AgboxError("nothing stored")
    credentials.store(entry.token_name, credentials.checked(secret))
    print(f"agbox: stored the token of `{entry.name}` on this machine")
    return 0


def _show(config: cfg.Config, name: str) -> int:
    """A password the proxy makes, never a stored secret."""
    if not config.creates:
        raise AgboxError('no field of security.inject takes "{created}"')
    master = auth.injected(config, config.auth[cfg.INJECT_MASTER])
    if master is None:
        raise AgboxError("no password was made yet: the first start makes the master")
    try:
        password = sandbox_inject.Creator(master, config.auth).password(name)
    except ValueError as error:
        raise AgboxError(f"auth: `{cfg.INJECT_MASTER}`: {error}") from None
    if password is None:
        raise AgboxError(
            f"no password is made for `{name}`: "
            + (
                "it is a secret of `auth`"
                if name.lower() in {each.lower() for each in config.auth}
                else "a name has up to 64 letters, digits, `.`, `_` and `-`"
            )
        )
    print(password)
    return 0


def _account(account: Account, words: list[str]) -> int:
    """`agbox auth 1password [set|clear]`: one account for every folder."""
    if len(words) > 1 or words[:1] not in ([], ["set"], ["clear"]):
        raise _usage()
    if not words:
        print(f"agbox: {_read_through(account)}")
        return 0
    if words[0] == "clear":
        if credentials.clear(account.stored_as):
            print(f"agbox: removed the {account.title}; {account.removed}")
        else:
            print(f"agbox: no {account.title} was stored")
        return 0
    if sys.stdin.isatty():
        print(f"agbox: {account.how_to_get}")
        try:
            secret = getpass.getpass("agbox: the token (not shown; empty: none): ")
        except EOFError:
            secret = ""
    else:
        secret = sys.stdin.readline()
    if not secret.strip():
        raise AgboxError("nothing stored")
    credentials.store(account.stored_as, credentials.checked(secret))
    print(f"agbox: stored the {account.title} on this machine; {account.stored}")
    return 0


def _read_through(account: Account) -> str:
    stored = credentials.load(account.stored_as) is not None
    return account.with_it if stored else account.without_it


def _from(entry: cfg.Auth) -> str:
    """Where a password manager holds the entry's token."""
    manager = providers.manager_of(entry.reference)
    assert manager is not None  # config checked it
    return f"{manager.title} ({entry.reference})"


def _status(config: cfg.Config) -> int:
    if not config.auth:
        print("agbox: no credentials in auth")
        return 0
    used = {*config.git_access.values(), *config.inject_names} | {
        name for name in config.auth if any(config.auth_uses(name))
    }
    code = 0
    for name, entry in config.auth.items():
        note = "" if name in used else "; nothing uses it"
        if entry.reference is not None:
            # Not read here: that would ask the password manager for it.
            print(f"agbox: {name}: token, read from {_from(entry)}{note}")
            continue
        stored = auth.token(entry) is not None
        code = code if stored else 1
        print(
            f"agbox: {name}: token, "
            + ("stored" if stored else f"not stored (`agbox auth set {name}`)")
            + note
        )
    used_managers = {
        providers.manager_of(entry.reference) for entry in config.auth.values()
    }
    for manager in providers.MANAGERS:
        if manager in used_managers and manager.account is not None:
            print(f"agbox: {_read_through(manager.account)}")
    return code


def whole_secret(text: str) -> str | None:
    """A secret of security.inject alone, as it is stored: with the default
    user name, whatever it holds itself."""
    text = text.strip()
    return f"{gitrepos.DEFAULT_USER}:{text}" if text else None


def secret_line(line: str) -> str:
    """ "user:token" from one line of input: that, or a token alone, which
    goes with the default user name."""
    line = line.strip()
    user, sep, token = line.partition(":")
    if not sep:
        user, token = gitrepos.DEFAULT_USER, line
    if not user or not token:
        raise AgboxError(
            "give the token as `user:token`, or the token alone"
            if not user
            else "nothing stored: the token is empty"
        )
    return f"{user}:{token}"


def ask_secret(
    name: str,
    ask: Callable[[str], str] = lambda prompt: input(f"agbox: {prompt}"),
    ask_hidden: Callable[[str], str] = lambda prompt: getpass.getpass(
        f"agbox: {prompt}"
    ),
    alone: bool = False,
    whole: bool = False,
) -> str | None:
    """ "user:token" for an entry, asked in the terminal; None when no token
    is given. alone: its host takes any user name (auth.token_alone), so none
    is asked for; one given with the token (`user:token`) is kept. whole: it
    is no "user:token" but a secret as it is, `:` and all, so no user name is
    asked for either."""
    default = gitrepos.DEFAULT_USER
    try:
        user = default
        if not alone and not whole:
            user = ask(f"user name for `{name}` (empty: {default}): ").strip() or user
        token = ask_hidden("the token (not shown; empty: none): ")
    except EOFError:  # input ended: nothing given
        return None
    token = token.strip()
    if whole:
        return whole_secret(token)
    if alone and ":" in token:
        return secret_line(token)
    return f"{user}:{token}" if token else None
