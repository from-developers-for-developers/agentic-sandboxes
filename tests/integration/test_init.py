# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox init`, for a folder and globally, and what it leaves behind."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import approval, generate, wizard
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import initialization
from tests.helpers import ScriptedUI, edit_config, touch


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    home = (tmp_path / "home").resolve()
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    yield home


@pytest.fixture
def folder(home: Path) -> Path:
    """A folder without settings of its own, holding a secret."""
    folder = home / "work" / "notes"
    folder.mkdir(parents=True)
    touch(folder, ".env", "SECRET=1")
    return folder


def init_global() -> None:
    with mock.patch("sys.stdout"):
        assert initialization.init_global("claude") == 0


def test_init_counts_as_approval(tmp_path: Path) -> None:
    folder = tmp_path / "other"
    folder.mkdir()
    with mock.patch("sys.stdout"):
        initialization.init(folder, "claude")
    approval.check(cfg.load(folder), interactive=False)


def test_global_settings_apply_to_a_folder_without_its_own(
    home: Path, folder: Path
) -> None:
    init_global()
    config = cfg.find(folder)
    assert config.is_global
    assert config.root == folder
    assert config.config_dir == cfg.global_dir()
    # Nothing is written into the folder; one image, one login for all folders.
    assert folder not in config.state_dir.parents
    assert generate.image_name(config, CLAUDE) == "agbox/global-claude:latest"
    other = cfg.find(home / "work")
    assert generate.image_name(other, CLAUDE) == generate.image_name(config, CLAUDE)
    assert generate.project_name(other) != generate.project_name(config)
    path = generate.write_all(
        config, CLAUDE, dockerfile_text=None, networks=[], git_identity={}
    )
    doc = yaml.safe_load(path.read_text())
    assert doc["volumes"]["claude-home"] == {"name": "agbox-global-claude-home"}
    assert {
        "type": "bind",
        "source": str(config.state_dir / "empty"),
        "target": str(folder / ".env"),
        "read_only": True,
    } in doc["services"]["claude"]["volumes"]
    assert not (folder / ".agbox").exists()


def test_a_folder_with_its_own_settings_wins(folder: Path) -> None:
    init_global()
    cfg.create(folder, "claude")
    assert not cfg.find(folder / ".").is_global


@pytest.mark.usefixtures("folder")
def test_home_and_above_are_refused(home: Path) -> None:
    init_global()
    for place in (home, home.parent, Path("/")):
        with pytest.raises(cfg.ConfigError):
            cfg.find(place)


def test_project_only_settings_are_refused_globally(folder: Path) -> None:
    init_global()
    edit_config(cfg.global_dir(), "services: []", "services: [mysql]")
    with pytest.raises(cfg.ConfigError):
        cfg.find(folder)


def test_global_settings_are_approved_once_for_all_folders(
    home: Path, folder: Path
) -> None:
    init_global()
    approval.check(cfg.find(folder), interactive=False)
    approval.check(cfg.find(home / "work"), interactive=False)
    edit_config(cfg.global_dir(), "  - .env\n", "")
    with pytest.raises(cfg.ConfigError):
        approval.check(cfg.find(folder), interactive=False)


@pytest.mark.usefixtures("home")
def test_global_wizard_skips_project_steps() -> None:
    ui = ScriptedUI(*[None] * 7)
    answers = wizard.run(cfg.global_dir(), ui, global_=True)
    assert answers is not None
    assert ui.steps == [
        "Git identity",
        "Agents",
        "Base image",
        "Internet",
        "Hidden files",
    ]
    assert ".env" in answers.hidden
    assert not answers.gitignore
