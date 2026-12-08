# SPDX-License-Identifier: GPL-3.0-or-later
"""agbox never writes through a link in the folder: the agent could have made
one pointing anywhere on this machine."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import rules, wizard
from agentic_sandboxes.cli import initialization
from tests.helpers import project


@pytest.fixture
def outside(tmp_path: Path) -> Path:
    folder = tmp_path / "outside"
    folder.mkdir()
    return folder


def _link(path: Path, target: Path, dangling: bool) -> Path:
    if not dangling:
        target.write_text("yours\n", encoding="utf-8")
    path.symlink_to(target)
    return target


@pytest.mark.parametrize("dangling", [True, False])
def test_init_refuses_an_agbox_yaml_link(
    tmp_path: Path, outside: Path, dangling: bool
) -> None:
    root = tmp_path / "app"
    root.mkdir()
    target = _link(root / cfg.CONFIG_NAME, outside / "target", dangling)
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        initialization.init(root, "claude")
    assert target.exists() is not dangling
    if not dangling:
        assert target.read_text(encoding="utf-8") == "yours\n"


@pytest.mark.parametrize("dangling", [True, False])
def test_create_refuses_a_link(tmp_path: Path, outside: Path, dangling: bool) -> None:
    root = tmp_path / "app"
    root.mkdir()
    target = _link(root / cfg.CONFIG_NAME, outside / "target", dangling)
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        cfg.create(root, "claude")
    assert target.exists() is not dangling


def test_add_agent_refuses_a_link(tmp_path: Path, outside: Path) -> None:
    (tmp_path / "app").mkdir()
    root = project(tmp_path / "app")
    real = outside / "agbox.yaml"
    real.write_text((root / cfg.CONFIG_NAME).read_text(encoding="utf-8"))
    (root / cfg.CONFIG_NAME).unlink()
    (root / cfg.CONFIG_NAME).symlink_to(real)
    before = real.read_text(encoding="utf-8")
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        cfg.add_agent(root, "codex")
    assert real.read_text(encoding="utf-8") == before


@pytest.mark.parametrize("dangling", [True, False])
def test_gitignore_is_never_written_through_a_link(
    tmp_path: Path, outside: Path, dangling: bool
) -> None:
    root = tmp_path / "app"
    root.mkdir()
    target = _link(root / ".gitignore", outside / "target", dangling)
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        wizard.add_to_gitignore(root)
    assert target.exists() is not dangling
    if not dangling:
        assert target.read_text(encoding="utf-8") == "yours\n"


def test_gitignore_is_appended_to(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("node_modules", encoding="utf-8")
    wizard.add_to_gitignore(tmp_path)
    text = (tmp_path / ".gitignore").read_text(encoding="utf-8")
    assert text.startswith("node_modules\n\n# agbox")
    assert text.endswith(f"{cfg.OVERRIDE_NAME}\n")


@pytest.mark.parametrize("dangling", [True, False])
def test_rules_are_never_written_through_a_link(
    tmp_path: Path, outside: Path, dangling: bool
) -> None:
    root = tmp_path / "app"
    root.mkdir()
    rules_target = _link(root / rules.RULES_NAME, outside / "rules", dangling)
    claude_target = _link(root / "CLAUDE.md", outside / "claude", dangling)
    rules.add(root, ["claude"])
    assert rules_target.exists() is not dangling
    assert claude_target.exists() is not dangling
    if not dangling:
        assert rules_target.read_text(encoding="utf-8") == "yours\n"
        assert claude_target.read_text(encoding="utf-8") == "yours\n"


def test_a_link_made_in_between_is_not_followed(tmp_path: Path, outside: Path) -> None:
    # The check passed, then a link appeared: O_NOFOLLOW refuses it.
    path = tmp_path / "file"
    target = outside / "target"
    real_refuse = cfg.refuse_link
    calls = []

    def late_link(p: Path) -> None:
        calls.append(p)
        if len(calls) == 1:
            real_refuse(p)
            p.symlink_to(target)
        else:
            real_refuse(p)

    from unittest import mock

    with (
        mock.patch.object(cfg, "refuse_link", late_link),
        pytest.raises(cfg.ConfigError, match="symbolic link"),
    ):
        cfg.write_in_folder(path, "x")
    assert not target.exists()


def test_rules_file_appearing_meanwhile_is_not_overwritten(tmp_path: Path) -> None:
    path = tmp_path / rules.RULES_NAME
    path.write_text("theirs", encoding="utf-8")
    with pytest.raises(cfg.ConfigError, match="appeared"):
        rules._create(path, "ours")
    assert path.read_text(encoding="utf-8") == "theirs"
