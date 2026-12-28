# SPDX-License-Identifier: GPL-3.0-or-later
"""The agents agbox can put in a sandbox.

An agent is only a description: how to install its CLI into an image, what
environment it needs, which folders under the sandbox home keep its state
(login, settings) between sessions, and the command that starts it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# How the proxy sends the stored secret (sandbox_proxy.CREDENTIAL_HEADERS):
# `Authorization: Bearer <secret>` or `x-api-key: <secret>`.
HEADER_BEARER = "bearer"
HEADER_API_KEY = "x-api-key"


@dataclass(frozen=True)
class CredentialKind:
    """One kind of secret the agent's API takes. The stored secret's start
    (`prefix`) says which kind it is; the agent then gets `placeholder` in
    `variable`, and the proxy sends the secret in `header`'s form."""

    title: str  # e.g. "subscription token"
    prefix: str
    variable: str
    placeholder: str
    header: str  # HEADER_BEARER or HEADER_API_KEY


@dataclass(frozen=True)
class Credential:
    """How the agent's login reaches its API through agbox's proxy: the
    agent gets the stored kind's placeholder and the proxy's address in
    `base_url_variable`; the proxy sends what it gets on to `api_host` over
    HTTPS, for `paths` only, with the stored secret in that kind's header,
    and drops every other credential header the agent sent."""

    api_host: str
    base_url_variable: str
    paths: tuple[str, ...]
    # The kinds accepted, the first the one the app gateway's placeholder is.
    kinds: tuple[CredentialKind, ...]
    # Shown when no token is stored: how to get one.
    how_to_get: str
    # Relative to /home/agent: where the agent keeps a login of its own, which
    # the agent could read (a warning names it when it is still there).
    stored_login: str
    # How the app's own token starts, when an SSH app (the Claude desktop app)
    # sends it to the sandbox: agbox's gateway swaps every such token for
    # the first kind's placeholder on this machine (`agbox enable ssh
    # --gateway`).
    token_prefix: str = ""
    # The agent's command that signs in and prints a token of the first kind
    # (`agbox token setup` runs it in a throwaway container); empty: none.
    setup: tuple[str, ...] = ()

    def kind_of(self, secret: str) -> CredentialKind | None:
        """The kind a stored secret is, by how it starts; None: none."""
        for kind in self.kinds:
            if secret.startswith(kind.prefix):
                return kind
        return None

    def accepted(self) -> str:
        """The kinds, as a message names them."""
        return " or ".join(f"{k.title} ({k.prefix}…)" for k in self.kinds)


@dataclass(frozen=True)
class Agent:
    name: str
    title: str
    # Shell commands, run as root while building the image; `{version}` is
    # the version to install, or `latest`.
    install: list[str]
    command: list[str]
    # Added to `command` to go on with this folder's last session
    # (`agbox resume`, and after a proposal was applied); a message can follow.
    resume: list[str]
    # What it exits with, at once, when there is no session to go on with.
    resume_failed: int
    # Answers with the latest version alone (agentversion.py). Empty: none,
    # and the agent is never upgraded by itself.
    latest_url: str = ""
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
    # How the agent's login reaches its API from this machine; None: agbox
    # can't run it (its login would have to be in the sandbox).
    credential: Credential | None = None
    # The key of its settings whose variables win over the environment the
    # agent starts with ("env" for Claude Code), or None. An SSH app passes
    # its own login and API address to the agent it starts; agbox's managed
    # settings put the placeholder and the proxy back.
    settings_env: str | None = None
    # The model `agbox init` proposes when your own settings on this machine
    # (own_settings, relative to your home) name none that `models` matches.
    # Empty: init doesn't ask.
    default_model: str = ""
    own_settings: str = ""
    models: str = ""
    # The settings with which it runs everything without asking; init asks.
    all_permissions: dict[str, Any] = field(default_factory=dict)

    def install_command(self, version: str | None = None) -> str:
        """`install` as one shell command, for a version (None: the latest)."""
        steps = " && ".join(self.install)
        return steps.replace("{version}", version or "latest")


from .claude import CLAUDE  # noqa: E402

AGENTS: dict[str, Agent] = {CLAUDE.name: CLAUDE}
