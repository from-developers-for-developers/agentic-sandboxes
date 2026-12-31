# SPDX-License-Identifier: GPL-3.0-or-later
"""What the agent may propose besides, while it sets the sandbox up.

`agbox init` can leave the settings to the agent (agentsetup.py). In that run
alone its proposal may also hold more hidden patterns, stand-ins for hidden
files, files for sandbox.copy, variables, MCP servers, and the git remotes and
tools' hosts that need a token. It names those; it never gives, sees or picks
a token: agbox makes up the `auth` name from the host the token goes to, so no
proposal can point a token you have stored at another host. Never
host_values, host_ports, mounts, open outbound, or less hidden: the format has
no way to say them.

A value read here is the agent's word. What decides is checked against this
machine: a stand-in must be a file git holds here, or the agent could have a
file git ignores shown to it.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from . import gitrepos, hidden, outbound, review, workspace
from .agents import AGENTS
from .config import (
    OVERRIDE_NAME,
    TOKEN_STORED,
    Config,
    ConfigError,
    mcp_token_host,
)
from .proposalentry import MAX_VALUE, ProposalError, control, entries, reason

HIDDEN = "hidden"
REPLACE = "replace"
COPY = "copy"
ENV = "env"
MCP = "mcp"
GIT_TOKENS = "git_tokens"
API_TOKENS = "api_tokens"

# Each key's fields besides `name` and `why`: (needed, optional).
FIELDS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    HIDDEN: ((), ()),
    REPLACE: (("with",), ()),
    COPY: ((), ()),
    ENV: (("value",), ("own",)),
    MCP: (("server",), ("own", "token", "send")),
    GIT_TOKENS: ((), ()),
    API_TOKENS: ((), ("send", "header", "methods", "paths", "env")),
}
# What to read twice: each lets something in or out.
RISKY = (GIT_TOKENS, API_TOKENS, MCP, COPY)
SETTING = {
    HIDDEN: "security.hidden",
    REPLACE: "security.replace",
    COPY: "sandbox.copy",
    ENV: "agent.env",
    MCP: "agent.mcp",
    GIT_TOKENS: "git.access",
    API_TOKENS: "security.api_tokens",
}
TITLE = {
    HIDDEN: "Hide files from the agent: they read as empty",
    REPLACE: "Show the agent a stand-in for a hidden file",
    COPY: "Copy something git ignores into the sandbox",
    ENV: "Set a variable for the agent",
    MCP: "Give the agent an MCP server",
    GIT_TOKENS: "Let the agent fetch from and push to a git remote",
    API_TOKENS: "Let the agent's tools call an API with a token of yours",
}
HTTP_PORTS = {"https": 443, "http": 80}


@dataclass(frozen=True)
class Token:
    """A token one item needs: its `auth` name, and where it goes."""

    auth: str
    host: str
    where: str  # as shown: the host, or the remote's repository


@dataclass(frozen=True)
class Item:
    key: str  # one of FIELDS
    name: str
    why: str
    # replace: the stand-in; env: the text; mcp and api_tokens: the entry.
    value: Any = None
    own: bool = False  # yours alone: goes to agbox.local.yaml
    token: Token | None = None
    url: str = ""  # git_tokens: the remote's, as shown and pinned
    old: str = ""  # what it replaces, as shown
    agent: str = ""  # mcp: whose server it is


def parse_items(data: dict[str, Any]) -> list[Item]:
    """The items of a proposal's mapping, checked by themselves alone."""
    found: list[Item] = []
    for key in FIELDS:
        for raw in entries(data, key):
            item = _item(key, raw)
            if any(item.name == other.name for other in found if other.key == key):
                raise ProposalError(f"proposal: `{key}`: `{item.name[:60]}` twice")
            found.append(item)
    return found


def _item(key: str, raw: Any) -> Item:
    where = f"proposal: `{key}`"
    needed, optional = FIELDS[key]
    required = {"name", "why", *needed}
    if (
        not isinstance(raw, dict)
        or not required <= set(raw)
        or not set(raw) <= required | set(optional)
    ):
        listed = ", ".join(f"`{f}:`" for f in ("name", *needed, "why"))
        extra = ", ".join(f"`{f}:`" for f in optional)
        raise ProposalError(
            f"{where}: each entry is {listed}"
            + (f", and may have {extra}" if extra else ", no more")
        )
    _plain(raw, where)
    name = raw["name"]
    if not isinstance(name, str) or not name.strip():
        raise ProposalError(f"{where}: `name` must be text")
    name = name.strip()
    for flag in ("own", "token"):
        if not isinstance(raw.get(flag, False), bool):
            raise ProposalError(f"{where}: `{flag}` is true or false")
    value: Any = None
    if key in (REPLACE, ENV):
        value = raw[needed[0]]
        if not isinstance(value, str):
            raise ProposalError(f"{where}: `{needed[0]}` must be text (quote it)")
    elif key == MCP:
        value = _server(raw, f"{where}: `{name[:60]}`")
    elif key == API_TOKENS:
        value = {f: raw[f] for f in optional if f in raw}
    token = Token("", "", "") if raw.get("token") is True else None
    own = raw.get("own", False) or token is not None
    return Item(key, name, reason(raw, where, name), value, own, token)


def _plain(value: Any, where: str) -> None:
    """Refuse control characters and very long texts anywhere in `value`,
    but in `why`, which is made one line."""
    if isinstance(value, dict):
        for key, inner in value.items():
            _plain(key, where)
            if key != "why":
                _plain(inner, where)
    elif isinstance(value, list):
        for inner in value:
            _plain(inner, where)
    elif isinstance(value, str) and (
        len(value) > MAX_VALUE or any(control(c) for c in value)
    ):
        raise ProposalError(f"{where}: a text is too long or holds control characters")


def _server(raw: dict[str, Any], where: str) -> dict[str, Any]:
    """An MCP server's entry, without any way to name a credential."""
    server = raw["server"]
    if not isinstance(server, dict):
        raise ProposalError(f"{where}: `server` is its entry: a `command` or a `url`")
    headers = server.get("headers")
    if {"auth", "headersHelper"} & set(server) or (
        isinstance(headers, dict)
        and any(str(name).lower() == "authorization" for name in headers)
    ):
        raise ProposalError(
            f"{where}: a server that needs a token says `token: true`, not how it "
            "gets one"
        )
    if "send" in raw and raw.get("token") is not True:
        raise ProposalError(f"{where}: `send` goes with `token: true`")
    entry = copy.deepcopy(server)
    if raw.get("token") is True:
        # The name is set once the host is known (see _with_token).
        entry["auth"] = {"send": raw.get("send", "bearer")}
    return entry


# ---- against the settings there are


def resolve(config: Config, items: list[Item]) -> list[Item]:
    """`items` less what is set already, each token named after its host;
    refused when one asks for what only you can give."""
    patterns = [*config.hidden, *(i.name for i in items if i.key == HIDDEN)]
    found: list[Item] = []
    for item in items:
        new = _RESOLVE[item.key](config, item, patterns)
        if new is not None:
            found.append(new)
    return found


def _refused(text: str) -> ProposalError:
    return ProposalError(f"{text}. Nothing was applied")


def _hidden(config: Config, item: Item, patterns: list[str]) -> Item | None:
    return None if item.name in config.hidden else item


def _copied(config: Config, item: Item, patterns: list[str]) -> Item | None:
    name = item.name.rstrip("/")
    if name in config.copy:
        return None
    if _in_git(name):
        raise _refused(f"the proposal copies {name}, which is git's own")
    if _covered(name, patterns):
        raise _refused(
            f"the proposal copies {name} into the sandbox, which `security.hidden` "
            "hides"
        )
    return replace(item, name=name)


def _replaced(config: Config, item: Item, patterns: list[str]) -> Item | None:
    target, source = _inside(item.name), _inside(item.value)
    if target is None or source is None:
        raise _refused(
            "the proposal's `replace` names a path outside this folder, which only "
            "you can do"
        )
    if config.replace.get(target) == source:
        return None
    if not _covered(target, patterns):
        raise _refused(
            f"the proposal replaces {target}, which is not hidden: a stand-in is "
            "for a hidden file alone"
        )
    held = set(workspace.files_going_in(config.root) or [])
    if source not in held or _covered(source, patterns):
        # Else a file git ignores here would be shown to the agent.
        raise _refused(
            f"the proposal shows {source} in place of {target}, but {source} is not "
            "a file git holds on this machine, or it is hidden; commit it here first"
        )
    now = config.replace.get(target)
    old = f"{target} shows {now}" if now else ""
    return replace(item, name=target, value=source, old=old)


def _inside(path: str) -> str | None:
    """`path` as relative to the folder, None when it isn't inside it."""
    parts = PurePosixPath(path).parts
    if not parts or path.startswith(("/", "~")) or ".." in parts or "\\" in path:
        return None
    return None if _in_git(path) else str(PurePosixPath(*parts))


def _in_git(path: str) -> bool:
    """Whether the path is in a git directory, whose config may hold a token;
    a disk may ignore letter case."""
    return any(part.casefold() == ".git" for part in PurePosixPath(path).parts)


def _covered(path: str, patterns: Iterable[str]) -> bool:
    """Whether `patterns` hide the path, or a folder it is in."""
    files, dirs = hidden.match([path], patterns, [path])
    return bool(files or dirs)


def _variable(config: Config, item: Item, patterns: list[str]) -> Item | None:
    now = config.environment.get(item.name)
    if now == item.value:
        return None
    # agbox.local.yaml's wins: one there is changed there.
    own = item.own or item.name in config.local_env
    return replace(item, own=own, old="" if now is None else f"{item.name}={now}")


def _mcp(config: Config, item: Item, patterns: list[str]) -> Item | None:
    agent = _mcp_agent(config)
    entry = item.value
    token = None
    if item.token is not None:
        host = mcp_token_host(entry.get("url", "")) if _is_text(entry, "url") else None
        if host is None:
            raise _refused(
                f"the MCP server {item.name} asks for a token, which goes only to an "
                "https URL on a host name (no port, no user)"
            )
        token = Token(f"mcp-{_label(host)}", host, host)
        entry = {**entry, "auth": {"name": token.auth, **entry["auth"]}}
    now = (config.mcp_servers(agent) or {}).get(item.name)
    if now == entry:
        return None
    own = item.own or item.name in config.local_mcp.get(agent, {})
    old = f"{item.name} {_json(now, 2)}" if now else ""
    return replace(item, value=entry, own=own, token=token, old=old, agent=agent)


def _is_text(entry: dict[str, Any], key: str) -> bool:
    return isinstance(entry.get(key), str)


def _mcp_agent(config: Config) -> str:
    """The agent whose servers are proposed: the first that takes any."""
    for name in config.agents:
        if AGENTS[name].managed_mcp is not None:
            return name
    raise _refused("the proposal adds an MCP server, which no agent here takes")


def _git_token(config: Config, item: Item, patterns: list[str]) -> Item | None:
    if item.name in config.git_access:
        return None
    remote = next((r for r in gitrepos.read(config.root) if r.name == item.name), None)
    if remote is None or remote.secret or remote.repo is None:
        why = remote.https_unknown if remote is not None else None
        raise _refused(
            f"the proposal asks for a token for the git remote {item.name}, which "
            + (why or "this folder doesn't have, or agbox can't send a token to")
        )
    token = Token(f"git-{_label(remote.repo.host)}", remote.repo.host, remote.shown)
    return replace(item, token=token, own=True, url=remote.url)


def _api_token(config: Config, item: Item, patterns: list[str]) -> Item | None:
    host = item.name.lower()
    if host in config.tools:
        return None
    token = Token(f"api-{_label(host)}", host, host)
    return replace(
        item, name=host, value={"auth": token.auth, **item.value}, token=token, own=True
    )


_RESOLVE = {
    HIDDEN: _hidden,
    REPLACE: _replaced,
    COPY: _copied,
    ENV: _variable,
    MCP: _mcp,
    GIT_TOKENS: _git_token,
    API_TOKENS: _api_token,
}


def _label(host: str) -> str:
    """A host as part of an `auth` name; no two hosts share one (a host
    name has no "_")."""
    return host.replace(".", "_")


def hosts(items: Iterable[Item]) -> list[tuple[str, str]]:
    """The hosts the items need on the outbound list, each with its reason."""
    found: dict[str, str] = {}
    for item in items:
        host = item.token.host if item.token else ""
        if not host and item.key == MCP and _is_text(item.value, "url"):
            host = _url_host(item.value["url"])
        if host:
            found.setdefault(host, f"{SETTING[item.key]} {item.name} is there")
    return list(found.items())


def _url_host(url: str) -> str:
    """A server's host as the outbound list writes it; "" for one that isn't
    a public name (a service of the sandbox's, say)."""
    try:
        parts = urlsplit(url)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return ""
    if port is not None and port != HTTP_PORTS.get(parts.scheme):
        host = f"{host}:{port}"
    try:
        return outbound.normalize(host)
    except ConfigError:
        return ""


# ---- showing them


def changes(items: Iterable[Item], shared: str) -> list[review.Change]:
    """The items as the changes you go through, what lets something in or out
    last. shared: agbox.yaml, as shown."""
    found = []
    for item in sorted(items, key=lambda i: i.key in RISKY):
        file = f"{OVERRIDE_NAME} (yours alone)" if item.own else shared
        careful = []
        if item.token is not None:
            careful.append(
                f"a token you give goes to {item.token.where}, added by the proxy; "
                "the agent never sees it, and can use it there"
            )
        if item.key == COPY:
            careful.append(
                "git doesn't hold it: the agent has not seen it yet, and will be "
                "able to read it"
            )
        found.append(
            review.Change(
                TITLE[item.key],
                f"{SETTING[item.key]} in {file}",
                review.body(_text(item), item.old),
                item.why,
                tuple(careful),
            )
        )
    return found


def _text(item: Item) -> str:
    if item.key == REPLACE:
        return f"{item.name} shows {item.value}"
    if item.key == ENV:
        return f"{item.name}={item.value}"
    if item.key == GIT_TOKENS:
        return item.name
    if item.key == MCP:
        return f"{item.name} {_json(item.value, 2)}"
    if item.key == API_TOKENS:
        limits = {k: v for k, v in item.value.items() if k != "auth"}
        return f"{item.name}" + (f" {_json(limits, 2)}" if limits else "")
    return item.name


def _json(value: Any, indent: int | None = None) -> str:
    return json.dumps(value, ensure_ascii=False, default=str, indent=indent)


def summary(items: Iterable[Item]) -> list[str]:
    """Each item in a few words, for the agent's next prompt: no value."""
    return [f"{SETTING[item.key]} {item.name}" for item in items]


# ---- agbox.local.yaml


def local_text(
    config: Config, items: Iterable[Item], auth: dict[str, dict[str, str]]
) -> str | None:
    """agbox.local.yaml's text with the items that are yours alone, the rest
    of it as it was (its own comments but agbox's go); None: nothing to
    write there. auth: where each token is kept, by its `auth` name."""
    from . import wizard

    own = [item for item in items if item.own]
    if not own:
        return None
    answers = copy.deepcopy(wizard.current(config))
    if not answers.local:
        raise ProposalError(
            f"{config.settings_name} holds your own `auth` or `git`; run `agbox "
            f"init` to move them to {OVERRIDE_NAME} first"
        )
    kept = answers.local_kept
    for item in own:
        if item.token is not None:
            answers.auth[item.token.auth] = dict(
                auth.get(item.token.auth, {"token": TOKEN_STORED})
            )
        if item.key == ENV:
            kept["env"] = {**kept.get("env", {}), item.name: item.value}
        elif item.key == MCP:
            servers = answers.local_mcp.setdefault(item.agent, {})
            servers[item.name] = item.value
        elif item.key == GIT_TOKENS and item.token is not None:
            answers.access[item.name] = item.token.auth
        elif item.key == API_TOKENS:
            tokens = kept.get("api_tokens", {})
            kept["api_tokens"] = {**tokens, item.name: item.value}
    return wizard.texts(answers)[OVERRIDE_NAME]


def pins(items: Iterable[Item]) -> set[tuple[str, str, str]]:
    """The remotes that get a token, as you were shown them: (name, URL,
    auth), see approval.approve_remotes."""
    return {
        (item.name, item.url, item.token.auth)
        for item in items
        if item.key == GIT_TOKENS and item.token is not None
    }
