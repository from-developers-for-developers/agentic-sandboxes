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
    # Files or folders in a project that show it is used there (for `agbox init`).
    markers: list[str] = field(default_factory=list)
    # Relative to /home/agent: where the agent reads its personal skills.
    # agbox puts its own there at every start (agbox-self-analysis), and
    # starts the agent with `command + ["/<skill> <why>"]` to run one.
    skills_dir: str | None = None


from .claude import CLAUDE  # noqa: E402

AGENTS: dict[str, Agent] = {CLAUDE.name: CLAUDE}
