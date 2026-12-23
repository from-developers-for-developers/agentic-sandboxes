# SPDX-License-Identifier: GPL-3.0-or-later
"""`auth:` entries: where each token comes from, on this machine.

An entry names a token, never its secret: `token: stored`, kept in the
Keychain (elsewhere ~/.config/agbox) and set with `agbox auth set NAME`, or
`token: "op://vault/item/field"`, read from 1Password at each start. agbox's
proxy adds it to git requests (`git.access`) and to remote MCP servers'
calls (`agent.mcp`'s `auth:`).
"""

from __future__ import annotations

from collections.abc import Iterable

from . import credentials, gitrepos, onepassword
from .config import Auth, Config
from .errors import AgboxError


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


MCP_HOW_TO_GET = (
    "best one allowed only what the MCP server needs (read-only where you can); "
    "sent as Basic, it goes with your user name there (often your email), "
    "with `send: bearer` alone"
)


def how_to_get(config: Config, name: str) -> str:
    """What kind of token to give `auth: NAME`, by what uses it."""
    if name in config.git_access.values():
        return gitrepos.HOW_TO_GET
    if any(
        a.auth == name for hosts in config.mcp_auth.values() for a in hosts.values()
    ):
        return MCP_HOW_TO_GET
    return "best one allowed only what it is used for"


def require_token(entry: Auth) -> str:
    secret = token(entry)
    if secret is None:
        raise AgboxError(
            f"auth: `{entry.name}` needs its token, and none is stored: run "
            f"`agbox auth set {entry.name}` on this machine"
        )
    return secret
