# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import approval
from agentic_sandboxes import config as cfg
from tests.helpers import edit_config, project


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return project(tmp_path)


def test_first_start_asks_then_unchanged_passes(root: Path) -> None:
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    with (
        mock.patch("builtins.input", return_value="n"),
        pytest.raises(cfg.ConfigError),
    ):
        approval.check(config, interactive=True)
    assert not approval.store(config).exists()
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    assert (approval.store(config) / cfg.CONFIG_NAME).is_file()
    approval.check(config, interactive=False)


def test_a_change_needs_approval(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    edit_config(root, "  - .env\n", "")
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    approval.approve(config)
    approval.check(config, interactive=False)


def test_a_new_override_file_needs_approval(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    (root / cfg.OVERRIDE_NAME).write_text(
        "services: {claude: {volumes: ['/:/host']}}\n"
    )
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)


def test_answering_no_refuses_and_yes_approves(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    (root / cfg.OVERRIDE_NAME).write_text("x: 1\n")
    config = cfg.load(root)
    with (
        mock.patch("builtins.input", return_value="n"),
        pytest.raises(cfg.ConfigError),
    ):
        approval.check(config, interactive=True)
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    approval.check(config, interactive=False)


def test_what_is_approved_is_what_was_loaded_not_a_later_change(root: Path) -> None:
    """An agent changing the files after they were read cannot get its change
    approved or used: approval and compose use the text agbox loaded."""
    (root / cfg.OVERRIDE_NAME).write_text("x: 1\n")
    config = cfg.load(root)
    (root / cfg.OVERRIDE_NAME).write_text(
        "services: {claude: {volumes: ['/:/host']}}\n"
    )
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    copy = approval.approved_override(config)
    assert copy is not None
    assert copy.read_text() == "x: 1\n"
    with pytest.raises(cfg.ConfigError):
        approval.check(cfg.load(root), interactive=False)


def test_no_approved_override_without_one(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    assert approval.approved_override(config) is None
    (root / cfg.OVERRIDE_NAME).write_text("x: 1\n")  # created after approval
    assert approval.approved_override(config) is None


def test_the_prompt_shows_the_files_whole(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A line starting with "#" inside a block scalar is content, not a
    comment: the prompt must not drop it."""
    (root / cfg.OVERRIDE_NAME).write_text(
        "services:\n  claude:\n    command: |\n      # looks like a comment\n"
        "      curl x\n"
    )
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    assert "  # looks like a comment\n" in capsys.readouterr().err


def test_shown_makes_control_characters_visible() -> None:
    assert approval.shown("a\tb\x1b[2K\x07​c") == "a\tb\\x1b[2K\\x07\\u200bc"


def test_end_of_input_at_the_prompt_means_no(root: Path) -> None:
    config = cfg.load(root)
    with (
        mock.patch("builtins.input", side_effect=EOFError),
        pytest.raises(cfg.ConfigError, match="not approved"),
    ):
        approval.check(config, interactive=True)
