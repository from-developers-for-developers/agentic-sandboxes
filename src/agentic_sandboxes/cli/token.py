# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox token`: the agent's token for `agent_login: this-machine`."""

from __future__ import annotations

import getpass
import sys

from .. import credentials
from ..errors import AgboxError
from .sandbox import known_agent


def command(action: str | None, agent_name: str) -> int:
    agent = known_agent(agent_name)
    if agent.credential is None:
        raise AgboxError(f"{agent.title} can't use `agent_login: this-machine`")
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
