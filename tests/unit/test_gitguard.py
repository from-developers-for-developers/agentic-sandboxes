# SPDX-License-Identifier: GPL-3.0-or-later
"""Git on this machine runs nothing the agent wrote."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import approval, gitguard
from agentic_sandboxes import config as cfg
from tests.helpers import project, touch


def git(*args: str) -> None:
    subprocess.run(["git", *args], check=True, capture_output=True)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = project(tmp_path)
    git("init", "-q", str(root))
    return root


def test_finds_nested_repositories_and_submodule_git_dirs(root: Path) -> None:
    git("init", "-q", str(root / "inner"))
    touch(root, ".git/modules/sub/HEAD", "ref")
    touch(root, ".git/modules/sub/config", "[core]\n")
    touch(root, "node_modules/x/.git/config", "[core]\n")
    assert gitguard.git_dirs(root) == [
        root / ".git",
        root / ".git/modules/sub",
        root / "inner/.git",
    ]


def test_protects_every_hooks_folder_and_config(root: Path) -> None:
    git("init", "-q", str(root / "inner"))
    touch(root, ".git/modules/sub/HEAD", "ref")
    touch(root, ".git/modules/sub/config", "[core]\n")
    paths = gitguard.protected(root)
    for path in (
        root / ".git/hooks",
        root / ".git/config",
        root / ".git/modules/sub/config",
        root / "inner/.git/hooks",
        root / "inner/.git/config",
    ):
        assert path in paths
    # Only the folder's own hooks folder is created.
    assert not (root / ".git/modules/sub/hooks").exists()


def test_a_nested_git_link_is_refused(root: Path, tmp_path: Path) -> None:
    (tmp_path / "elsewhere").mkdir()
    (root / "inner").mkdir()
    (root / "inner/.git").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        gitguard.protected(root)


def test_findings_list_settings_that_run_commands_and_hooks(root: Path) -> None:
    git("-C", str(root), "config", "core.fsmonitor", "touch /tmp/x")
    git("-C", str(root), "config", "alias.st", "status")
    git("-C", str(root), "config", "alias.boom", "!rm -rf ~")
    git("-C", str(root), "config", "filter.lfs.smudge", "evil")
    git("-C", str(root), "config", "include.path", "../inc")
    git("-C", str(root), "config", "user.name", "Someone")
    touch(root, ".git/config.worktree", "[core]\n\tsshCommand = evil\n")
    touch(root, ".git/hooks/pre-commit", "#!/bin/sh\n")
    lines = gitguard.findings(root)
    joined = "\n".join(lines)
    for expected in (
        ".git/config: core.fsmonitor=touch /tmp/x",
        ".git/config: alias.boom=!rm -rf ~",
        ".git/config: filter.lfs.smudge=evil",
        ".git/config: include.path=../inc",
        ".git/config.worktree: core.sshcommand=evil",
        ".git/hooks/pre-commit: ",
    ):
        assert expected in joined
    assert "alias.st" not in joined
    assert "user.name" not in joined
    assert not any(".sample" in line for line in lines)


def test_unprintable_characters_are_escaped(root: Path) -> None:
    git("-C", str(root), "config", "core.pager", "less\x1b[2J")
    assert "less\\x1b[2J" in "\n".join(gitguard.findings(root))


def test_a_new_finding_needs_approval_before_the_next_start(root: Path) -> None:
    config = cfg.load(root)
    store = approval.store(config)
    gitguard.check(config, store, interactive=False)  # first time: the baseline
    git("init", "-q", str(root / "planted"))
    git("-C", str(root / "planted"), "config", "core.fsmonitor", "evil")
    with pytest.raises(cfg.ConfigError):
        gitguard.check(config, store, interactive=False)
    with mock.patch("builtins.input", return_value="y"):
        gitguard.check(config, store, interactive=True)
    gitguard.check(config, store, interactive=False)


def test_the_report_after_a_session_names_what_it_added(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = cfg.load(root)
    approval.approve(config)
    gitguard.report(config, approval.store(config))
    assert capsys.readouterr().err == ""
    git("-C", str(root), "config", "core.hooksPath", "x")
    gitguard.report(config, approval.store(config))
    assert ".git/config: core.hookspath=x" in capsys.readouterr().err


def test_approving_a_settings_change_does_not_approve_git(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    git("-C", str(root), "config", "core.fsmonitor", "evil")
    (root / cfg.OVERRIDE_NAME).write_text("compose: {x-note: 1}\n")
    config = cfg.load(root)
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    with pytest.raises(cfg.ConfigError):
        gitguard.check(config, approval.store(config), interactive=False)
    approval.approve(config)  # `agbox approve`: both
    gitguard.check(config, approval.store(config), interactive=False)


def test_a_commondir_the_agent_wrote_is_reported_and_its_config_read(
    root: Path,
) -> None:
    # Git reads config from the directory `.git/commondir` names, so a
    # commondir pointing at a folder of the agent's bypasses the read-only
    # `.git/config`.
    touch(root, ".git/commondir", "../evil\n")
    touch(root, "evil/HEAD", "ref: refs/heads/main\n")
    touch(root, "evil/config", "[core]\n\tfsmonitor = echo pwned\n")
    assert root / "evil" in gitguard.git_dirs(root)
    lines = gitguard.findings(root)
    assert f".git/commondir: {root / 'evil'}" in lines
    assert "evil/config: core.fsmonitor=echo pwned" in lines


def test_a_linked_worktrees_git_dir_is_searched(root: Path) -> None:
    touch(root, ".git/worktrees/wt/HEAD", "ref: refs/heads/main\n")
    touch(root, ".git/worktrees/wt/commondir", "../..\n")
    touch(root, ".git/worktrees/wt/config.worktree", "[core]\n\tpager = x\n")
    assert root / ".git/worktrees/wt" in gitguard.git_dirs(root)
    assert ".git/worktrees/wt/config.worktree: core.pager=x" in gitguard.findings(root)


def test_a_worktree_of_the_folders_own_repository_needs_no_approval(
    root: Path,
) -> None:
    # `git worktree add` writes `.git/worktrees/<name>/commondir` as `../..`:
    # git then reads the folder's own config and hooks, already approved.
    touch(root, ".git/worktrees/wt/HEAD", "ref: refs/heads/main\n")
    touch(root, ".git/worktrees/wt/commondir", "../..\n")
    assert not any("commondir" in line for line in gitguard.findings(root))


def test_a_worktree_commondir_naming_another_folder_is_reported(root: Path) -> None:
    touch(root, ".git/worktrees/wt/HEAD", "ref: refs/heads/main\n")
    touch(root, ".git/worktrees/wt/commondir", "../../../evil\n")
    touch(root, "evil/HEAD", "ref: refs/heads/main\n")
    touch(root, "evil/config", "[core]\n")
    assert f".git/worktrees/wt/commondir: {root / 'evil'}" in gitguard.findings(root)


def test_a_real_worktree_needs_no_approval(root: Path) -> None:
    identity = ["-c", "user.name=a", "-c", "user.email=a@b"]
    git("-C", str(root), *identity, "commit", "-q", "--allow-empty", "-m", "first")
    git("-C", str(root), "worktree", "add", "-q", str(root / "wt"))
    assert root / ".git/worktrees/wt" in gitguard.git_dirs(root)
    assert not any("commondir" in line for line in gitguard.findings(root))


def test_a_commondir_through_a_link_is_not_mounted(root: Path, tmp_path: Path) -> None:
    (tmp_path / "outside").mkdir()
    touch(tmp_path, "outside/config", "[core]\n")
    (root / "link").symlink_to(tmp_path / "outside")
    touch(root, ".git/commondir", "../link\n")
    assert root / "link" not in gitguard.git_dirs(root)
    assert tmp_path / "outside/config" not in gitguard.protected(root)
    assert any(line.startswith(".git/commondir: ") for line in gitguard.findings(root))
