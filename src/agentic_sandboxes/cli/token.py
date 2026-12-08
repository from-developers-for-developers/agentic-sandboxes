# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox token`: tokens kept on this machine for the sandbox's proxy to add:
the agent's (`agent_login: host`) and the folder's git remotes'.

  agbox token                         what is stored, for this folder
  agbox token set|clear [AGENT]       the agent's (default: claude)
  agbox token set|clear git [REMOTE]  a remote's of this folder, by its name
                                      (origin) or URL; the only one if omitted
"""

from __future__ import annotations

import getpass
import sys
from collections.abc import Callable
from pathlib import Path

from .. import config as cfg
from .. import credentials, gitrepos
from ..errors import AgboxError
from .sandbox import known_agent

ACTIONS = ("set", "clear")


def command(words: list[str], start: Path) -> int:
    action = words[0] if words and words[0] in ACTIONS else None
    target = words[1:] if action else words
    if target[:1] == ["git"]:
        if len(target) > 2:  # noqa: PLR2004
            raise AgboxError("usage: agbox token [set|clear] git [REMOTE]")
        config = cfg.find(start)
        remote = git_remote(config, target[1] if len(target) == 2 else None)  # noqa: PLR2004
        return _git(action, config, remote)
    if len(target) > 1:
        raise AgboxError(
            "usage: agbox token [set|clear] [AGENT] or [set|clear] git [REMOTE]"
        )
    if action is None and not target:
        return _status(start)
    return _agent(action, target[0] if target else "claude")


def _agent(action: str | None, name: str) -> int:
    agent = known_agent(name)
    if agent.credential is None:
        raise AgboxError(f"{agent.title} can't use `agent_login: host`")
    if action == "set":
        if sys.stdin.isatty():
            text = getpass.getpass(f"agbox: {agent.title}'s token (not shown): ")
        else:
            text = sys.stdin.readline()
        token = credentials.checked(text)
        if not token.startswith("sk-ant-"):
            print(
                "agbox: warning: this doesn't look like a token from "
                "`claude setup-token` (sk-ant-…); stored anyway",
                file=sys.stderr,
            )
        credentials.store(agent.name, token)
        print(f"agbox: stored {agent.title}'s token on this machine")
        return 0
    if action == "clear":
        if credentials.clear(agent.name):
            print(f"agbox: removed {agent.title}'s token")
        else:
            print(f"agbox: no token of {agent.title}'s was stored")
        return 0
    stored = credentials.load(agent.name) is not None
    print(
        f"agbox: {agent.title}'s token is "
        + ("stored" if stored else f"not stored; {agent.credential.how_to_get}")
    )
    return 0 if stored else 1


def git_remote(config: cfg.Config, wanted: str | None) -> gitrepos.Remote:
    """The folder's remote named `wanted` (its name or URL); without one, the
    only remote agbox can give a token."""
    found = [r for r in gitrepos.read(config.root) if r.repo is not None]
    if wanted is not None:
        for item in found:
            if wanted in (item.name, item.url):
                return item
        repo = gitrepos.parse(wanted)
        for item in found:
            if repo is not None and item.repo == repo:
                return item
        raise AgboxError(
            f"`{wanted}` is not one of this folder's remotes"
            + (f" ({', '.join(r.name for r in found)})" if found else "")
        )
    if len(found) == 1:
        return found[0]
    if not found:
        raise AgboxError(
            "this folder has no git remote agbox can give a token "
            "(an HTTPS or SSH URL with a host name)"
        )
    names = sorted({r.name for r in found})
    raise AgboxError(
        f"name the remote: `agbox token set git REMOTE`, one of {', '.join(names)}"
    )


def _git(action: str | None, config: cfg.Config, remote: gitrepos.Remote) -> int:
    assert remote.repo is not None
    name = gitrepos.token_name(config.folder_id, remote.repo)
    what = f"{remote.name} ({remote.shown})"
    if action == "set":
        if sys.stdin.isatty():
            print(f"agbox: a token for {what}: {gitrepos.HOW_TO_GET}")
            secret = ask_git_secret(
                remote.repo.host,
                lambda prompt: input(f"agbox: {prompt}"),
                lambda prompt: getpass.getpass(f"agbox: {prompt}"),
            )
        else:  # "user:token", or a token alone
            secret = _git_secret_line(sys.stdin.readline())
        if secret is None:
            raise AgboxError("nothing stored")
        credentials.store(name, credentials.checked(secret))
        print(f"agbox: stored the git token for {what} on this machine")
        return 0
    if action == "clear":
        if credentials.clear(name):
            print(f"agbox: removed the git token for {what}")
        else:
            print(f"agbox: no git token for {what} was stored")
        return 0
    stored = credentials.load(name) is not None
    print(
        f"agbox: the git token for {what} is "
        + ("stored" if stored else f"not stored; `agbox token set git {remote.name}`")
    )
    return 0 if stored else 1


def _git_secret_line(line: str) -> str:
    """ "user:token" from one line of input: that, or a token alone, which
    goes with the default user name."""
    line = line.strip()
    user, sep, token = line.partition(":")
    if not sep:
        user, token = gitrepos.DEFAULT_USER, line
    if not user or not token:
        raise AgboxError(
            "give the git token as `user:token`, or the token alone"
            if not user
            else "nothing stored: the token is empty"
        )
    return f"{user}:{token}"


def ask_git_secret(
    host: str, ask: Callable[[str], str], ask_hidden: Callable[[str], str]
) -> str | None:
    """ "user:token" for a repository on `host`, asked in the terminal; None
    when no token is given."""
    default = gitrepos.DEFAULT_USER
    try:
        user = ask(f"user name for {host} (empty: {default}): ").strip() or default
        token = ask_hidden("the token (not shown; empty: later): ")
    except EOFError:  # input ended: nothing given
        return None
    token = token.strip()
    return f"{user}:{token}" if token else None


def _status(start: Path) -> int:
    code = _agent(None, "claude")
    try:
        config = cfg.find(start)
    except AgboxError:
        return code
    shown: set[gitrepos.Repo] = set()
    for remote in gitrepos.read(config.root):
        if remote.repo is None or remote.repo in shown:
            continue
        shown.add(remote.repo)
        name = gitrepos.token_name(config.folder_id, remote.repo)
        if credentials.load(name) is not None:
            print(f"agbox: the git token for {remote.name} ({remote.shown}) is stored")
    return code
