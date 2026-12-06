# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox init` in a terminal, driven by scripted answers in a real git repo."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import generate, wizard
from tests.helpers import SAIL_COMPOSE, ScriptedUI, touch

ALL_STEPS = [
    "Git identity",
    "Agents",
    "Base image",
    "Services",
    "Internet",
    "Hidden files",
    ".gitignore",
]


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """A Laravel Sail app in a git repository, with secrets lying around."""
    root = (tmp_path / "app").resolve()
    touch(root, "docker-compose.yml", SAIL_COMPOSE)
    touch(root, ".env", "X=1")
    touch(root, "config/gcp.json", '{"type": "service_account", "private_key": "-"}')
    touch(root, ".claude/settings.json", "{}")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root


def test_defaults_all_the_way(root: Path) -> None:
    ui = ScriptedUI(*[None] * 10)
    answers = wizard.run(root, ui)
    assert answers is not None
    assert ui.steps == ALL_STEPS
    assert answers.outbound == "strict"
    assert answers.agents == ["claude"]
    assert answers.image == "service:app"
    assert answers.services == ["mysql"]
    assert answers.network is None
    assert ".env" in answers.hidden
    assert "config/gcp.json" in answers.hidden
    assert answers.git_identity == {}
    assert answers.gitignore


def test_custom_choices_end_up_in_agbox_yaml(root: Path) -> None:
    ui = ScriptedUI(
        lambda options: len(options) - 1,  # git: custom
        "Claude (sandbox)",
        "bot@example.com",  # name, email
        None,  # agents
        lambda options: len(options) - 2,  # base: custom
        "python:3.12-slim",
        wizard.WHOLE_NETWORK,
        1,  # internet: open
        None,  # hidden: as proposed
        "storage/app/private/, *.p8",  # more patterns
        True,  # .gitignore
        True,  # write
    )
    answers = wizard.run(root, ui)
    assert answers is not None
    wizard.write(root, answers)
    config = cfg.load(root)
    assert config.image == "python:3.12-slim"
    assert config.network == "sail"
    assert config.services == []
    assert config.outbound == "open"
    assert config.git_identity == {
        "name": "Claude (sandbox)",
        "email": "bot@example.com",
    }
    assert "storage/app/private/" in config.hidden
    assert "*.p8" in config.hidden
    assert generate.commit_identity(config)["GIT_AUTHOR_NAME"] == "Claude (sandbox)"
    ignored = subprocess.run(
        ["git", "-C", str(root), "check-ignore", "-q", cfg.OVERRIDE_NAME],
        check=False,
    )
    assert ignored.returncode == 0


def test_declining_writes_nothing(root: Path) -> None:
    ui = ScriptedUI(*[None] * 9, False)
    assert wizard.run(root, ui) is None
    assert not (root / cfg.CONFIG_NAME).exists()


def test_without_compose_or_git_fewer_steps(tmp_path: Path) -> None:
    with mock.patch("shutil.which", return_value=None):
        ui = ScriptedUI(*[None] * 6)
        answers = wizard.run(tmp_path, ui)
    assert answers is not None
    assert ui.steps == ["Agents", "Base image", "Internet", "Hidden files"]
    assert answers.image is None
