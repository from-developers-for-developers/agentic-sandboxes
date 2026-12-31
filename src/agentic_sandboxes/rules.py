# SPDX-License-Identifier: GPL-3.0-or-later
"""AGBOX-RULES.md: how agents should behave in the project, for every agent.

`agbox init` offers to add it: the rules file itself, written once and then
the project's own (committed, edited by you, never overwritten), and a line
pointing to it in the agents' instruction files. CLAUDE.md imports it
(`@AGBOX-RULES.md`); AGENTS.md, read by many agents, has no imports, so it
asks to follow it. The sandbox mounts the file read-only, like agbox.yaml.
These are instructions, not protections: the sandbox enforces its limits
without them.
"""

from __future__ import annotations

import os
from importlib.resources import files
from pathlib import Path

from .config import write_in_folder
from .errors import ConfigError

RULES_NAME = "AGBOX-RULES.md"
# Instruction files agents read, and the line that points each to the rules.
REFERENCES = {
    "CLAUDE.md": f"@{RULES_NAME}",
    "AGENTS.md": f"Follow the rules in {RULES_NAME}.",
}
# The instruction file to create for an agent when the project has none.
AGENT_FILES = {"claude": "CLAUDE.md", "codex": "AGENTS.md"}


def text() -> str:
    return (files("agentic_sandboxes") / "assets" / RULES_NAME).read_text(
        encoding="utf-8"
    )


def targets(root: Path, agents: list[str]) -> list[str]:
    """The instruction files that get a line: those the project has, else
    the first agent's own."""
    found = [name for name in REFERENCES if _usable(root, name)]
    if found:
        return found
    own = next((AGENT_FILES[a] for a in agents if a in AGENT_FILES), None)
    return [own] if own else []


def add(root: Path, agents: list[str]) -> list[str]:
    """Write the rules file when there is none, and the line pointing to it
    into each target that doesn't mention it yet; returns what was written."""
    written = []
    rules = root / RULES_NAME
    if not rules.exists() and not rules.is_symlink():
        _create(rules, text())
        written.append(RULES_NAME)
    real_root = root.resolve()
    lines: dict[Path, list[str]] = {}
    for name in targets(root, agents):
        # CLAUDE.md is often a link to AGENTS.md: one file, both lines.
        lines.setdefault((real_root / name).resolve(), []).append(REFERENCES[name])
    for path, wanted in lines.items():
        if real_root not in path.parents:  # a link out of the folder
            continue
        current = path.read_text(encoding="utf-8") if path.exists() else ""
        if RULES_NAME in current:
            continue
        lead = "\n" if current and not current.endswith("\n") else ""
        # `path` is resolved: a link swapped in since is refused, not followed.
        write_in_folder(
            path,
            lead + ("\n" if current else "") + "\n".join(wanted) + "\n",
            append=True,
        )
        written.append(path.relative_to(real_root).as_posix())
    return written


def _create(path: Path, content: str) -> None:
    """A new file of the folder: never an existing one, never through a link."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o644)
    except FileExistsError:
        raise ConfigError(
            f"{path} appeared while agbox was writing it; check it and try again"
        ) from None
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(content)


def _usable(root: Path, name: str) -> bool:
    """An instruction file of the project's, inside the folder (a link to a
    file elsewhere is left alone)."""
    path = root / name
    if not path.is_file():
        return False
    real_root = root.resolve()
    return real_root in path.resolve().parents
