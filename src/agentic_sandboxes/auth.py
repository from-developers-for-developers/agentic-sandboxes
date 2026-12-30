# SPDX-License-Identifier: GPL-3.0-or-later
"""`auth:` entries: where each token comes from, on this machine.

An entry names a token, never its secret: `token: stored`, kept in the
Keychain (elsewhere ~/.config/agbox) and set with `agbox auth set NAME`, or
`token: "op://vault/item/field"`, read from 1Password at each start. agbox's
proxy adds it to git requests (`git.access`), to remote MCP servers' calls
(`agent.mcp`'s `auth:`) and to command-line tools' (`security.api_tokens`).
"""

from __future__ import annotations

from collections.abc import Iterable

from . import credentials, gitrepos, onepassword
from .config import Auth, Config


def token(entry: Auth) -> str | None:
    """A `token:` entry's "user:token": stored (None when it isn't), or read
    from 1Password now (stopping when it can't be)."""
    if entry.op is None:
        return credentials.load(entry.token_name)
    secret = credentials.checked(onepassword.read(entry.op))
    if entry.op_user is None:
        # The field's "user:token", or a token alone.
        return secret if ":" in secret else f"{gitrepos.DEFAULT_USER}:{secret}"
    user = entry.op_user
    if onepassword.is_reference(user):
        user = credentials.checked(onepassword.read(user))
    return f"{user}:{secret}"


def read_ahead(entries: Iterable[Auth]) -> None:
    """Read the 1Password references of the entries at once, for token() to
    find (onepassword.read_all)."""
    onepassword.read_all(
        [
            reference
            for entry in entries
            for reference in (entry.op, entry.op_user)
            if onepassword.is_reference(reference)
        ]
    )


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


def how_to_get(config: Config, name: str) -> str:
    """What kind of token to give `auth: NAME`, by what uses it."""
    if name in config.git_access.values():
        return gitrepos.HOW_TO_GET
    servers, tools = config.auth_uses(name)
    if servers:
        return MCP_HOW_TO_GET
    if tools:
        return TOOL_HOW_TO_GET
    return "best one allowed only what it is used for"
