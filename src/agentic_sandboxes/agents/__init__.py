# SPDX-License-Identifier: GPL-3.0-or-later
"""The agents agbox can put in a sandbox.

An agent is only a description: how to install its CLI into an image, what
environment it needs, which folders under the sandbox home keep its state
(login, settings) between sessions, and the command that starts it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Credential:
    """How the agent's login reaches its API through agbox's proxy
    (`agent.login: host`): the agent gets `placeholder` in
    `token_variable` and the proxy's address in `base_url_variable`; the proxy
    sends what it gets on to `api_host` over HTTPS, for `paths` only, with
    `Authorization: Bearer <the stored token>` in place of the placeholder."""

    api_host: str
    base_url_variable: str
    token_variable: str
    placeholder: str
    paths: tuple[str, ...]
    # Shown when no token is stored: how to get one.
    how_to_get: str
    # Relative to /home/agent: where the agent keeps a login of its own, which
    # the agent could read (a warning names it when it is still there).
    stored_login: str
    # How the app's own token starts, when an SSH app (the Claude desktop app)
    # sends it to the sandbox: agbox's gateway swaps every such token for
    # `placeholder` on this machine (`agbox enable ssh --gateway`).
    token_prefix: str = ""


@dataclass(frozen=True)
class Agent:
    name: str
    title: str
    install: list[str]  # shell commands, run as root while building the image
    command: list[str]
    env: dict[str, str] = field(default_factory=dict)
    # Relative to /home/agent; kept between sessions.
    home_dirs: list[str] = field(default_factory=list)
    # Where the agent reads settings an administrator enforces (its folder is
    # mounted read-only from agbox's state, so the agent cannot change them),
    # and agbox's defaults there.
    managed_settings: str | None = None
    default_settings: dict[str, Any] = field(default_factory=dict)
    # Where the agent reads the MCP servers an administrator sets, its only
    # ones (agent.mcp), as {"mcpServers": {...}}; in managed_settings' folder.
    # None: agent.mcp can't name this agent.
    managed_mcp: str | None = None
    # Files or folders in a project that show it is used there (for `agbox init`).
    markers: list[str] = field(default_factory=list)
    # Relative to /home/agent: where the agent reads its personal skills.
    # agbox puts its own there at every start (agbox-self-analysis), and
    # starts the agent with `command + ["/<skill> <why>"]` to run one.
    skills_dir: str | None = None
    # How the agent's login can stay out of the sandbox; None: it can't.
    credential: Credential | None = None
    # The key of its settings whose variables win over the environment the
    # agent starts with ("env" for Claude Code), or None. An SSH app passes
    # its own login and API address to the agent it starts; agbox's managed
    # settings put the placeholder and the proxy back (`agent.login: host`).
    settings_env: str | None = None


from .claude import CLAUDE  # noqa: E402

AGENTS: dict[str, Agent] = {CLAUDE.name: CLAUDE}
