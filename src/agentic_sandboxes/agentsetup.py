# SPDX-License-Identifier: GPL-3.0-or-later
"""The agent sets the sandbox up: `agbox init`'s choice to leave it to it.

init writes the safe defaults, with no token but the agent's own (which stays
on this machine) and no MCP server, and notes here that the next start is the
agent's to propose the rest in (setupproposal.py). That note is in the folder's
state, out of the sandbox's reach, and goes once that run asked you about a
proposal or ended without one: from then on a proposal holds only what any
session may propose.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from . import proposal
from .agents import Agent
from .config import Config

SKILL = "agbox-project-setup"
STATE_NAME = "agent-setup"
START = (
    "the user left this sandbox's settings to you: work out what the project "
    "needs, ask them what you can't, and propose it."
)


def _note(config: Config) -> Path:
    return config.state_dir / STATE_NAME


def begin(config: Config) -> None:
    """The next start of the agent sets the sandbox up. What an earlier
    session left proposed goes: it may have run with tokens, and was not told
    it may propose this much."""
    proposal.clear(config)
    config.state_dir.mkdir(parents=True, exist_ok=True)
    _note(config).write_text("", encoding="utf-8")


def pending(config: Config) -> bool:
    return _note(config).is_file()


def end(config: Config) -> None:
    _note(config).unlink(missing_ok=True)


def bare(config: Config, agent: Agent) -> Config:
    """`config` for a setup session: an empty list of MCP servers is the
    agent's whole list, so it starts neither the project's own nor
    those its home has from before."""
    return replace(config, agent_mcp={**config.agent_mcp, agent.name: {}})


def gives(config: Config) -> list[str]:
    """What the settings give that a setup session must not have: it reads
    the whole project, and proposes what the sandbox gets."""
    found = []
    if config.git_access:
        found.append("git tokens (git.access)")
    if config.tools:
        found.append("tools' tokens (security.api_tokens)")
    if config.injected:
        found.append("secrets for requests (security.inject)")
    if any(config.mcp_servers(agent) for agent in config.agents):
        found.append("MCP servers (agent.mcp)")
    if config.mounts:
        found.append("folders of this machine (sandbox.mounts)")
    if any(folder.source for folder in config.extra_folders):
        found.append("folders of this project as they are here (sandbox.folders)")
    if config.host_values:  # often a login's token
        found.append("values of this machine (sandbox.host_values)")
    if config.host_ports:
        found.append("ports of this machine (security.host_ports)")
    if config.outbound != "strict":
        found.append("the whole internet (security.outbound: open)")
    return found


def refused(problem: str) -> str:
    """Why the agent goes on after a proposal agbox would not take."""
    return (
        "agbox did not take your proposal, and the user was not asked: "
        f"{' '.join(problem.split())[:800]} Write the whole proposal again, "
        "corrected."
    )
