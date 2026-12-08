# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox token`: the agent's token, kept on this machine for the sandbox's
proxy to add (`agent_login: host`). Git's credentials are `agbox auth`.

  agbox token                         whether it is stored
  agbox token set|clear [AGENT]       the agent's (default: claude)
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

from .. import credentials
from ..errors import AgboxError
from .sandbox import known_agent

ACTIONS = ("set", "clear")


def command(words: list[str], start: Path) -> int:
    action = words[0] if words and words[0] in ACTIONS else None
    target = words[1:] if action else words
    if target[:1] == ["git"]:
        raise AgboxError(
            "git's tokens are `auth` entries now: `agbox auth set NAME` (see "
            "auth and git.access in agbox.yaml)"
        )
    if len(target) > 1:
        raise AgboxError("usage: agbox token [set|clear] [AGENT]")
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


def _status(start: Path) -> int:
    return _agent(None, "claude")
