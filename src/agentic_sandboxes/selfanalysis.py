# SPDX-License-Identifier: GPL-3.0-or-later
"""The agent checks its own sandbox: on the first start, and after a change.

agbox ships a skill, agbox-self-analysis, that has the agent check the
sandbox has what the project needs and say what to add to agbox.yaml. It
starts the agent with that skill on a folder's first start, and again when
the settings changed since the last run, telling it which ones, so it checks
only what they affect. What was analysed is kept in the folder's state, out
of the sandbox's reach.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .config import CONFIG_NAME, MOVED, OVERRIDE_NAME, Config, flatten

SKILL = "agbox-self-analysis"
STATE_NAME = "analysed.json"
# A changed value is shown to the agent up to this length.
SHOWN = 120


def _settings(config: Config) -> dict[str, Any]:
    """The settings the analysis depends on, as approved."""
    raw = yaml.safe_load(config.texts.get(CONFIG_NAME) or "") or {}
    data = flatten(raw, Path(CONFIG_NAME)) if isinstance(raw, dict) else {}
    data.pop("agent.self_analysis", None)
    data[OVERRIDE_NAME] = config.texts.get(OVERRIDE_NAME)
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
        return "first start of this folder's sandbox: check everything."
    now = _settings(config)
    changed = []
    for key in sorted(set(last) | set(now)):
        if last.get(key) == now.get(key):
            continue
        if key == OVERRIDE_NAME:
            changed.append(f"{OVERRIDE_NAME} (plain Docker Compose) changed")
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


def prompt(why: str) -> str:
    """The agent's first message: the skill, with why it runs."""
    return f"/{SKILL} {why}"
