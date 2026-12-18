# SPDX-License-Identifier: GPL-3.0-or-later
"""`auth:` entries: where each credential comes from, on this machine.

An entry names a key or a token, never its secret:

- `ssh:` a public key (an `ssh-ed25519 AAAA…` line or a .pub file): the key
  stays in your SSH agent, which agbox finds by itself (your usual agent,
  1Password, Bitwarden, Secretive: whichever holds it), and the sandbox signs
  through a filter that offers only the keys in use. A private key file
  works too, but is copied into the sandbox, where the agent can read it.
- `token: stored`: a token kept in the Keychain (elsewhere ~/.config/agbox),
  set with `agbox auth set NAME`, or `token: "op://vault/item/field"`, read
  from 1Password at each start; agbox's proxy adds it to git requests
  (`git.access`) and to remote MCP servers' calls (`agent.mcp`'s `auth:`).
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from . import credentials, gitrepos, onepassword, sshagent, sshkeys
from .config import Auth, Config, ConfigError
from .errors import AgboxError


@dataclass(frozen=True)
class SshKey:
    """An `ssh:` entry, read."""

    auth: str  # the entry's name
    public: str | None  # "type base64", for a key used through your agent
    fingerprint: str | None
    private_file: Path | None = None  # a private key file, copied in
    # The private key next to a .pub file, if there is one: agbox can offer
    # to add it to your agent.
    beside: Path | None = None
    agent: Path | None = None  # `ssh.agent`, when given


def ssh_key(entry: Auth, config: Config) -> SshKey:
    """What an `ssh:` entry names; refused when it can't be read, or lies in
    the folder (the agent could swap it)."""
    assert entry.ssh is not None
    text = entry.ssh.strip()
    what = f"auth: `{entry.name}`"
    agent = (
        _path(entry.agent, entry, config, f"{what}: ssh.agent") if entry.agent else None
    )
    if text.startswith(("ssh-", "ecdsa-", "sk-")):
        key = sshagent.parse_public(text, f"{what}: `{text[:40]}…`")
        return SshKey(entry.name, key.public, key.fingerprint, agent=agent)
    path = _path(text, entry, config, f"{what}: `{text}`")
    try:
        content = path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError as error:
        raise ConfigError(f"{what}: `{text}`: {error.strerror or error}") from None
    first = content.splitlines()[0] if content else ""
    if "PRIVATE KEY" in first:
        return SshKey(entry.name, None, None, private_file=path, agent=agent)
    key = sshagent.parse_public(first, f"{what}: `{text}`")
    beside = path.with_suffix("") if path.suffix == ".pub" else None
    if beside is not None and not beside.is_file():
        beside = None
    return SshKey(entry.name, key.public, key.fingerprint, beside=beside, agent=agent)


def _path(text: str, entry: Auth, config: Config, what: str) -> Path:
    path = Path(text).expanduser()
    if not path.is_absolute():
        path = entry.base / path
    return sshagent.outside_folder(path, config, what)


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


# ---- which SSH agent holds the keys


@dataclass(frozen=True)
class Found:
    """Where the keys used through an agent are: one agent's socket, or why
    none will do."""

    socket: Path | None
    # Keys no agent here holds, by auth name.
    missing: tuple[SshKey, ...] = ()
    # Each agent and the keys it holds, when no single one holds them all.
    split: tuple[tuple[str, tuple[str, ...]], ...] = ()
    asked: tuple[str, ...] = ()  # the agents asked, by name


def find_agent(keys: list[SshKey]) -> Found:
    """The SSH agent that holds every key (those with a public key): the one
    `ssh.agent` names, else the first of the agents running here."""
    wanted = [k for k in keys if k.public]
    if not wanted:
        return Found(None)
    named = {k.agent for k in wanted if k.agent is not None}
    if len(named) > 1:
        raise ConfigError(
            "auth: the SSH keys name different agents (ssh.agent); the sandbox uses one"
        )
    if named:
        socket = named.pop()
        if not _is_socket(socket):
            raise ConfigError(f"auth: ssh.agent {socket} is not a running SSH agent")
        agents = [sshkeys.Agent(str(socket), socket, usual=True)]
    else:
        agents = sshkeys.agents()
    held: list[tuple[sshkeys.Agent, set[str]]] = [
        (a, {k.fingerprint for k in sshkeys.agent_keys(a)}) for a in agents
    ]
    asked = tuple(a.name for a, _ in held)
    for agent, prints in held:
        if all(k.fingerprint in prints for k in wanted):
            return Found(agent.socket, asked=asked)
    anywhere = set().union(*(p for _, p in held)) if held else set()
    missing = tuple(k for k in wanted if k.fingerprint not in anywhere)
    if missing:
        return Found(None, missing=missing, asked=asked)
    split = tuple(
        (agent.name, tuple(k.auth for k in wanted if k.fingerprint in prints))
        for agent, prints in held
        if any(k.fingerprint in prints for k in wanted)
    )
    return Found(None, split=split, asked=asked)


def adding_agent() -> sshkeys.Agent | None:
    """The agent `ssh-add` adds a key file to: the one SSH_AUTH_SOCK names
    (an app's agent takes no key files)."""
    return next((a for a in sshkeys.agents() if a.from_env), None)


def _is_socket(path: Path) -> bool:
    try:
        return stat.S_ISSOCK(path.stat().st_mode)
    except OSError:
        return False


def explain(found: Found) -> str:
    """Why no agent will do, and what to do, in words."""
    if found.split:
        where = "; ".join(
            f"{agent}: {', '.join(names)}" for agent, names in found.split
        )
        return (
            f"the SSH keys in auth are in different agents ({where}); the sandbox "
            "uses one: put them in the same agent"
        )
    names = ", ".join(k.auth for k in found.missing)
    asked = ", ".join(found.asked) or "none is running"
    hint = (
        "add it to your SSH agent (`ssh-add FILE`), or to 1Password, then start again"
    )
    if os.environ.get("SSH_AUTH_SOCK") is None and not found.asked:
        hint = "start your SSH agent (or 1Password's), then start again"
    if sshkeys.ONEPASSWORD in found.asked:
        hint += (
            "; 1Password's SSH agent serves only the vaults its agent.toml lists "
            f"({sshkeys.agent_toml_path()}; with none, the Private/Personal "
            "vault)"
        )
    return f"no SSH agent here holds the key of {names} (asked: {asked}); {hint}"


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
