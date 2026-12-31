# SPDX-License-Identifier: GPL-3.0-or-later
"""The agent checks its own sandbox: on the first start, and after a change.

agbox ships a skill, agbox-self-analysis, that has the agent check the sandbox
has what the project needs. It starts the agent with that skill on a folder's
first start, to propose what is missing (see proposal.py), and again when the
settings changed since the last run, telling it which ones, so it checks only
what they affect. After you agree to a proposal, agbox has it go on with its
last conversation, to verify what was applied. What was analysed is kept in the
folder's state, out of the sandbox's reach.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .agents import Agent
from .config import (
    CONFIG_NAME,
    MOVED,
    OVERRIDE_NAME,
    Config,
    flatten,
    own_settings,
)

SKILL = "agbox-self-analysis"
STATE_NAME = "analysed.json"
# A changed value is shown to the agent up to this length.
SHOWN = 120
FIRST = (
    "first start of this folder's sandbox: check everything, and propose what "
    "is missing."
)


def _settings(config: Config) -> dict[str, Any]:
    """The settings the analysis depends on, as approved."""
    raw = yaml.safe_load(config.texts.get(CONFIG_NAME) or "") or {}
    data = flatten(raw, Path(config.settings_name)) if isinstance(raw, dict) else {}
    for key in ("agent.self_analysis", "agent.upgrade"):
        data.pop(key, None)
    local = config.texts.get(OVERRIDE_NAME)
    for key, value in own_settings(local, Path(config.local_name)).items():
        data[f"{OVERRIDE_NAME}: {key}"] = value
    # As JSON keeps it, so a saved copy compares equal (YAML has dates).
    normal: dict[str, Any] = json.loads(json.dumps(data, default=str))
    return normal


def _show(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False)
    return text if len(text) <= SHOWN else text[: SHOWN - 1] + "…"


def reason(config: Config) -> str | None:
    """Why the agent should analyse its sandbox now, or None."""
    if not config.self_analysis:
        return None
    try:
        last = json.loads((config.state_dir / STATE_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        last = None
    # A record from before the settings had groups names none of today's.
    if not isinstance(last, dict) or set(last) & set(MOVED):
        return FIRST
    now = _settings(config)
    changed = []
    for key in sorted(set(last) | set(now)):
        if last.get(key) == now.get(key):
            continue
        if key == OVERRIDE_NAME:  # its `compose:`, recorded before it was gone
            changed.append(f"{OVERRIDE_NAME}'s compose: is gone")
        else:
            changed.append(f"{key}: {_show(last.get(key))} -> {_show(now.get(key))}")
    if not changed:
        return None
    return (
        "agbox settings changed since the last analysis; check only what these "
        "changes affect: " + "; ".join(changed)
    )


def record(config: Config) -> None:
    """Remember the settings this analysis ran with."""
    config.state_dir.mkdir(parents=True, exist_ok=True)
    path = config.state_dir / STATE_NAME
    path.write_text(json.dumps(_settings(config), sort_keys=True), encoding="utf-8")


def verify(applied: str) -> str:
    """Why it runs after agbox applied the agent's proposal."""
    return (
        f"agbox applied your proposal ({_line(applied)}) and rebuilt the "
        "sandbox: check that it works now, and propose again only what still fails."
    )


def failed(applied: str) -> str:
    """Why it runs after the sandbox would not start with the proposal. The
    error stays out: it is this machine's (a build's or compose's output,
    which can quote a hidden file such as the folder's .env); the user saw it
    and decides what of it the agent gets."""
    return (
        f"agbox could not start the sandbox with your proposal ({_line(applied)}). "
        "agbox.yaml is back as it was (allowed domains stay). The error is in the "
        "user's terminal, not here: ask them for it, then find the cause and "
        "propose a fix."
    )


def _line(text: str, limit: int = 4 * SHOWN) -> str:
    line = " ".join(text.split())
    return line if len(line) <= limit else line[: limit - 1] + "…"


def prompt(agent: Agent, why: str, skill: str = SKILL) -> str:
    """The agent's first message: the skill, with why it runs."""
    return f"{agent.skill_sign}{skill} {why}"
