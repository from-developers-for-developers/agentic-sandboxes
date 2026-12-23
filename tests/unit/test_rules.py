# SPDX-License-Identifier: GPL-3.0-or-later
"""AGBOX-RULES.md: written once, pointed to from the agents' instruction files."""

from __future__ import annotations

from pathlib import Path

import yaml

from agentic_sandboxes import config as cfg
from agentic_sandboxes import generate, rules
from agentic_sandboxes.agents import CLAUDE
from tests.helpers import commit, project


def test_the_rules_cover_a_secret_found_despite_the_sandbox() -> None:
    text = rules.text()
    assert "never repeat its value" in text
    assert "which file holds it" in text


def test_existing_instruction_files_get_their_own_line(tmp_path: Path) -> None:
    (tmp_path / "CLAUDE.md").write_text("# Project\nUse tabs.")
    (tmp_path / "AGENTS.md").write_text("# Agents\n")
    assert rules.targets(tmp_path, ["claude"]) == ["CLAUDE.md", "AGENTS.md"]
    written = rules.add(tmp_path, ["claude"])
    assert written == ["AGBOX-RULES.md", "CLAUDE.md", "AGENTS.md"]
    assert (tmp_path / "CLAUDE.md").read_text() == (
        "# Project\nUse tabs.\n\n@AGBOX-RULES.md\n"
    )
    assert (
        (tmp_path / "AGENTS.md")
        .read_text()
        .endswith("\nFollow the rules in AGBOX-RULES.md.\n")
    )
    # A second time: nothing is added twice, and edited rules are kept.
    (tmp_path / "AGBOX-RULES.md").write_text("ours")
    assert rules.add(tmp_path, ["claude"]) == []
    assert (tmp_path / "AGBOX-RULES.md").read_text() == "ours"


def test_claude_md_linked_to_agents_md_gets_both_lines_once(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text("# Agents\n")
    (tmp_path / "CLAUDE.md").symlink_to("AGENTS.md")
    assert rules.add(tmp_path, ["claude"]) == ["AGBOX-RULES.md", "AGENTS.md"]
    assert (tmp_path / "AGENTS.md").read_text() == (
        "# Agents\n\n@AGBOX-RULES.md\nFollow the rules in AGBOX-RULES.md.\n"
    )


def test_a_link_out_of_the_folder_is_left_alone(tmp_path: Path) -> None:
    folder = tmp_path / "app"
    folder.mkdir()
    outside = tmp_path / "elsewhere.md"
    outside.write_text("theirs\n")
    (folder / "CLAUDE.md").symlink_to(outside)
    rules.add(folder, ["claude"])
    assert outside.read_text() == "theirs\n"


def test_the_rules_file_is_read_only_in_the_sandbox(tmp_path: Path) -> None:
    root = project(tmp_path)
    (root / rules.RULES_NAME).write_text("rules")
    commit(root)
    text = generate.compose_yaml(cfg.load(root), CLAUDE, [], {})
    volumes = yaml.safe_load(text)["services"][CLAUDE.name]["volumes"]
    path = str(root / rules.RULES_NAME)
    assert {"type": "bind", "source": path, "target": path, "read_only": True} in (
        volumes
    )
