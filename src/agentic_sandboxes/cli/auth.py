# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox auth`: the credentials of `auth:` in agbox.yaml (and your global
settings), as they are on this machine.

  agbox auth                each entry: which SSH agent holds its key, or
                            whether its token is stored
  agbox auth set NAME       store a `token: stored` entry's token
  agbox auth clear NAME     remove it
"""

from __future__ import annotations

import getpass
import sys
from collections.abc import Callable
from pathlib import Path

from .. import auth, credentials, gitrepos, sshkeys
from .. import config as cfg
from ..errors import AgboxError

ACTIONS = ("set", "clear")


def command(words: list[str], start: Path) -> int:
    config = cfg.find(start)
    if not words:
        return _status(config)
    action, names = words[0], words[1:]
    if action not in ACTIONS or len(names) != 1:
        raise AgboxError("usage: agbox auth [set NAME | clear NAME]")
    entry = config.auth.get(names[0])
    if entry is None:
        raise AgboxError(
            f"`{names[0]}` is not in auth ({', '.join(config.auth) or 'none'})"
        )
    if not entry.token:
        raise AgboxError(
            f"`{entry.name}` is an SSH key: its secret stays in your SSH agent; "
            "nothing to store"
        )
    if entry.op is not None:
        raise AgboxError(
            f"`{entry.name}`'s token is read from 1Password ({entry.op}) at each "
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
        secret = ask_secret(entry.name)
    else:  # "user:token", or a token alone
        secret = secret_line(sys.stdin.readline())
    if secret is None:
        raise AgboxError("nothing stored")
    credentials.store(entry.token_name, credentials.checked(secret))
    print(f"agbox: stored the token of `{entry.name}` on this machine")
    return 0


def _status(config: cfg.Config) -> int:
    if not config.auth:
        print("agbox: no credentials in auth")
        return 0
    used = set(config.git_access.values()) | {
        a.auth for hosts in config.mcp_auth.values() for a in hosts.values()
    }
    code = 0
    agents = [
        (a, {k.fingerprint for k in sshkeys.agent_keys(a)}) for a in sshkeys.agents()
    ]
    for name, entry in config.auth.items():
        note = "" if name in used else "; neither git.access nor an MCP server uses it"
        if entry.op is not None:
            # Not read here: that would ask 1Password for it.
            print(f"agbox: {name}: token, read from 1Password ({entry.op}){note}")
            continue
        if entry.token:
            stored = auth.token(entry) is not None
            code = code if stored else 1
            print(
                f"agbox: {name}: token, "
                + ("stored" if stored else f"not stored (`agbox auth set {name}`)")
                + note
            )
            continue
        try:
            key = auth.ssh_key(entry, config)
        except AgboxError as error:
            print(f"agbox: {name}: SSH key: {error}")
            code = 1
            continue
        if key.private_file is not None:
            where = f"key file {key.private_file}, copied into the sandbox"
        else:
            holders = [a.name for a, prints in agents if key.fingerprint in prints]
            where = f"in {', '.join(holders)}" if holders else "in no SSH agent"
            code = code if holders else 1
        print(f"agbox: {name}: SSH key, {where}{note}")
    return code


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
) -> str | None:
    """ "user:token" for an entry, asked in the terminal; None when no token
    is given."""
    default = gitrepos.DEFAULT_USER
    try:
        user = ask(f"user name for `{name}` (empty: {default}): ").strip() or default
        token = ask_hidden("the token (not shown; empty: none): ")
    except EOFError:  # input ended: nothing given
        return None
    token = token.strip()
    return f"{user}:{token}" if token else None
