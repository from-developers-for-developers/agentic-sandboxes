# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox token`: tokens kept on this machine for the sandbox's proxy to add:
the agent's (`agent_login: host`) and the git hosts' (`git_repos`).

  agbox token                         what is stored, for this folder
  agbox token set|clear [AGENT]       the agent's (default: claude)
  agbox token set|clear git HOST      a git host's, e.g. bitbucket.org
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
        if len(target) != 2:  # noqa: PLR2004
            raise AgboxError("name the git host: `agbox token set git bitbucket.org`")
        host = target[1].lower()
        if gitrepos.parse(f"https://{host}/a/b") is None:
            raise AgboxError(f"`{target[1]}` is not a host name")
        return _git(action, host)
    if len(target) > 1:
        raise AgboxError(
            "usage: agbox token [set|clear] [AGENT] or [set|clear] git HOST"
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


def _git(action: str | None, host: str) -> int:
    name = gitrepos.token_name(host)
    if action == "set":
        if sys.stdin.isatty():
            hint = gitrepos.HOW_TO_GET.get(host)
            if hint:
                print(f"agbox: best a token for the repository only; {hint}")
            secret = ask_git_secret(
                host,
                lambda prompt: input(f"agbox: {prompt}"),
                lambda prompt: getpass.getpass(f"agbox: {prompt}"),
            )
        else:  # "user:token", or a token for a host whose user name is fixed
            secret = _git_secret_line(host, sys.stdin.readline())
        if secret is None:
            raise AgboxError("nothing stored")
        credentials.store(name, credentials.checked(secret))
        print(f"agbox: stored the git token for {host} on this machine")
        return 0
    if action == "clear":
        if credentials.clear(name):
            print(f"agbox: removed the git token for {host}")
        else:
            print(f"agbox: no git token for {host} was stored")
        return 0
    stored = credentials.load(name) is not None
    print(
        f"agbox: the git token for {host} is "
        + ("stored" if stored else f"not stored; `agbox token set git {host}`")
    )
    return 0 if stored else 1


def _git_secret_line(host: str, line: str) -> str:
    """ "user:token" from one line of input: that, or a token alone where the
    host fixes the user name."""
    line = line.strip()
    user, sep, token = line.partition(":")
    if not sep:
        user, token = gitrepos.USERS.get(host, ""), line
    if not user or not token:
        raise AgboxError(
            f"give the git token for {host} as `user:token`"
            if not user
            else "nothing stored: the token is empty"
        )
    return f"{user}:{token}"


def ask_git_secret(
    host: str, ask: Callable[[str], str], ask_hidden: Callable[[str], str]
) -> str | None:
    """ "user:token" for `host`, asked in the terminal; None when no token is
    given. The user name has a default where the host fixes one."""
    default = gitrepos.USERS.get(host, "")
    user = ""
    try:
        while not user:
            user = (
                ask(
                    f"user name for {host}"
                    + (f" (empty: {default})" if default else "")
                    + ": "
                ).strip()
                or default
            )
        token = ask_hidden(f"the token for {host} (not shown; empty: later): ")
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
    hosts = sorted({r.host for r in map(gitrepos.parse, config.git_repos) if r})
    for host in hosts:
        code = max(code, _git(None, host))
    return code
