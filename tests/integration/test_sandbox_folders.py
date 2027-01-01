# SPDX-License-Identifier: GPL-3.0-or-later
"""sandbox.folders: the sandbox's own folders, kept on this machine, and
folders of the project it may read."""

from __future__ import annotations

import socket
import stat
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import approval, docker, generate, workspace
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import workspace as workspace_cli
from agentic_sandboxes.cli.main import main
from tests.helpers import commit, edit_config, project, touch
from tests.integration.test_projects_flow import Volumes, clone_of, git, volumes

__all__ = ["volumes"]  # a fixture

OWN = "{at: .tool}"
SHOWN = "{at: /mnt/reports, from: build/reports}"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return commit(project(tmp_path))


def folders(root: Path, *entries: str) -> cfg.Config:
    listed = "".join(f"    - {entry}\n" for entry in entries)
    edit_config(root, "  folders: []\n", f"  folders:\n{listed}")
    return cfg.load(root)


def mounts(config: cfg.Config) -> dict[str, dict[str, Any]]:
    doc = yaml.safe_load(generate.compose_yaml(config, CLAUDE, [], {}))
    return {v["target"]: v for v in doc["services"]["claude"]["volumes"]}


def own(config: cfg.Config) -> Path:
    [entry] = [e for e in config.extra_folders if e.source is None]
    return workspace.kept_folder(config, entry)


def test_an_own_folder_is_private_writable_and_outside_the_project(
    root: Path, volumes: Volumes
) -> None:
    config = folders(root, OWN)
    workspace_cli.fill(config, CLAUDE)
    path = own(config)
    assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert root not in path.parents
    assert config.state_dir not in path.parents  # a plain reset removes that
    assert mounts(config)[str(root / ".tool")] == {
        "type": "bind",
        "source": str(path),
        "target": str(root / ".tool"),
    }
    clone = clone_of(volumes, config, None)
    assert (clone / ".tool").is_dir()
    assert "/.tool/" in (clone / ".git" / "info" / "exclude").read_text().splitlines()
    (path / "state").write_text("x")
    workspace_cli.fill(config, CLAUDE)
    assert (path / "state").read_text() == "x"


def test_a_folder_of_the_project_is_read_only(root: Path) -> None:
    touch(root, "build/reports/a.txt")
    config = folders(root, SHOWN)
    assert workspace.check_folders(config, None) == []
    assert mounts(config)["/mnt/reports"] == {
        "type": "bind",
        "source": str(root / "build/reports"),
        "target": "/mnt/reports",
        "read_only": True,
    }


def test_one_that_is_not_here_is_named_and_left_out(root: Path) -> None:
    config = folders(root, SHOWN)
    [line] = workspace.check_folders(config, None)
    assert f"no {root / 'build/reports'}" in line
    assert "/mnt/reports" not in mounts(config)


def test_no_folder_of_the_project_is_ever_writable(root: Path) -> None:
    touch(root, "build/reports/a.txt")
    config = folders(root, OWN, SHOWN)
    data = cfg.data_dir()
    for mount in mounts(config).values():
        if mount["type"] == "bind" and root in Path(mount["source"]).parents:
            assert mount["read_only"] is True
    assert data in own(config).parents


@pytest.mark.parametrize(
    "entry",
    [
        "{at: ../x}",
        "{at: /etc}",
        "{at: ~/x}",
        "{at: .}",
        "{at: ''}",
        "{at: .git/x}",
        "{at: a/.GIT}",
        "{at: .agbox}",
        "{at: .agbox/shared}",
        "{at: agbox.yaml}",
        "{at: Agbox-dev.local.yaml}",
        "{at: AGBOX-RULES.md}",
        "{at: 'a*'}",
        '{at: "a\\nb"}',
        "{at: x, from: y}",
        "{at: /etc/x, from: y}",
        "{at: /mnt/../etc, from: y}",
        "{at: /mnt/a/b, from: y}",
        "{at: /mnt/x, from: ../y}",
        "{at: /mnt/x, from: /etc}",
        "{at: /mnt/x, from: .}",
        "{at: /mnt/x, from: .git}",
        "{at: /mnt/x, from: node_modules/x}",
        "{at: /mnt/x, from: null}",
        "{at: /mnt/x, from: secrets}",
        "{at: secrets/x}",
        "{at: x, mode: rw}",
        "{from: x}",
        "x",
    ],
)
def test_refused_entries(root: Path, entry: str) -> None:
    with pytest.raises(cfg.ConfigError, match="sandbox.folders"):
        folders(root, entry)


@pytest.mark.parametrize("other", ["{at: .tool}", "{at: .TOOL/x}"])
def test_entries_do_not_overlap(root: Path, other: str) -> None:
    with pytest.raises(cfg.ConfigError, match="one another"):
        folders(root, OWN, other)


def test_an_own_folder_is_over_no_copy_and_no_stand_in(root: Path) -> None:
    edit_config(root, "  copy: []\n", "  copy: [.tool/docs]\n")
    with pytest.raises(cfg.ConfigError, match=r"sandbox\.copy"):
        folders(root, OWN)
    edit_config(root, "  copy: [.tool/docs]\n", "  copy: []\n")
    touch(root, "fake")
    edit_config(root, "  replace: {}\n", "  replace: {.tool/x: fake}\n")
    with pytest.raises(cfg.ConfigError, match=r"security\.replace"):
        cfg.load(root)


def test_files_git_holds_are_never_covered(root: Path) -> None:
    touch(root, ".Tool/a.txt")
    commit(root)
    config = folders(root, OWN)
    with pytest.raises(cfg.ConfigError, match=r"\.Tool/a\.txt"):
        workspace.check_folders(config, None)


@pytest.mark.parametrize("name", [".env", "node_modules/x/.env", "sub/.git/config"])
def test_nothing_hidden_is_shown(root: Path, name: str) -> None:
    touch(root, f"build/reports/{name}")
    config = folders(root, SHOWN)
    with pytest.raises(cfg.ConfigError, match="sandbox.folders"):
        mounts(config)


def test_no_link_and_no_socket_is_shown(
    root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = folders(root, SHOWN)
    (tmp_path / "elsewhere" / "reports").mkdir(parents=True)
    (root / "build").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        mounts(config)
    (root / "build").unlink()
    (root / "build" / "reports").mkdir(parents=True)
    monkeypatch.chdir(root / "build" / "reports")  # a short name for the socket
    with socket.socket(socket.AF_UNIX) as listening:
        listening.bind("s")
        with pytest.raises(cfg.ConfigError, match="socket"):
            mounts(config)


def test_a_link_the_agent_left_is_moved_out_of_the_mount_s_way(
    root: Path, tmp_path: Path, volumes: Volumes, capsys: pytest.CaptureFixture[str]
) -> None:
    config = folders(root, "{at: a/b}")
    workspace_cli.fill(config, CLAUDE)
    clone = clone_of(volumes, config, None)
    programs = tmp_path / "programs"
    (programs / "b").mkdir(parents=True)
    (clone / "a" / "b").rmdir()
    (clone / "a").rmdir()
    (clone / "a").symlink_to(programs)
    for running in (False, True):
        volumes.running = running
        workspace_cli.fill(config, CLAUDE)
        assert not (clone / "a").is_symlink()
        assert (clone / "a" / "b").is_dir()
    assert "a/b: a was not a folder; moved to a.aside-" in capsys.readouterr().err
    (clone / "a" / "b").rmdir()
    (clone / "a" / "b").symlink_to(programs)
    workspace_cli.fill(config, CLAUDE)
    assert not (clone / "a" / "b").is_symlink()
    assert (programs / "b").is_dir()


def test_what_the_clone_held_there_stays_and_is_named(
    root: Path, volumes: Volumes, capsys: pytest.CaptureFixture[str]
) -> None:
    config = cfg.load(root)
    workspace_cli.fill(config, CLAUDE)
    clone = clone_of(volumes, config, None)
    touch(clone, ".tool/old")
    config = folders(root, OWN)
    workspace_cli.fill(config, CLAUDE)
    assert (clone / ".tool" / "old").exists()
    assert ".tool: what the clone held there" in capsys.readouterr().err
    workspace_cli.fill(config, CLAUDE)
    assert ".tool:" not in capsys.readouterr().err
    assert git(clone, "status", "--porcelain", ".tool") == ""


def test_its_place_on_this_machine_is_never_a_link(root: Path, tmp_path: Path) -> None:
    config = folders(root, OWN)
    path = own(config)
    path.parent.mkdir(parents=True)
    path.symlink_to(tmp_path)
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        workspace.make_folders(config)


def test_an_added_project_s_folders_are_not_used(tmp_path: Path) -> None:
    other = commit(project(tmp_path, "other"))
    folders(other, OWN)
    main = commit(project(tmp_path, "main"))
    edit_config(main, "  projects: []\n", "  projects:\n    - path: ../other\n")
    config = cfg.load(main)
    assert str(other / ".tool") not in mounts(config)


def test_the_first_approval_says_what_the_agent_reads(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = folders(root, SHOWN)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    assert "read everything in build/reports" in capsys.readouterr().err


def test_init_keeps_the_setting(root: Path) -> None:
    config = folders(root, OWN, SHOWN)
    text = cfg.render(["claude"], folders=[e.written for e in config.extra_folders])
    assert cfg.load(root, text=text).extra_folders == config.extra_folders


def test_a_tool_s_variable_reaches_the_agent(root: Path) -> None:
    edit_config(root, "  env: {}\n", "  env:\n    WW_SIDE: sandbox\n")
    assert cfg.load(root).environment == {"WW_SIDE": "sandbox"}


def test_a_project_with_ww_gets_nothing_by_itself(root: Path) -> None:
    before = set(mounts(cfg.load(root)))
    touch(root, "ww.yaml", "{}")
    assert set(mounts(cfg.load(root))) == before


def test_the_folders_command(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = folders(root, OWN, SHOWN)
    assert main(["-C", str(root), "folders"]) == 0
    printed = capsys.readouterr().out
    assert str(own(config)) in printed
    assert str(root / "build/reports") in printed
    assert main(["-C", str(root), "folders", ".tool"]) == 0
    assert capsys.readouterr().out == f"{own(config)}\n"
    assert main(["-C", str(root), "folders", "nope"]) == 1


def reset(root: Path, *args: str) -> int:
    with (
        mock.patch.object(docker, "require_docker"),
        mock.patch.object(docker, "running_containers", return_value=[]),
        mock.patch.object(docker, "remove", return_value=[]),
        mock.patch.object(docker, "volumes_starting", return_value=[]),
    ):
        return main(["-C", str(root), "reset", *args])


def test_reset_keeps_the_folders_unless_told(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = folders(root, OWN)
    workspace.make_folders(config)
    kept = touch(own(config), "state")
    other = touch(workspace.folder(config), "from-before/state")
    note = touch(workspace.folder(config), "copied.json", "{}")
    assert reset(root, "--yes") == 0
    assert note.exists()
    assert reset(root, "--all", "--yes") == 0
    assert kept.exists()
    assert not note.exists()
    assert str(own(config)) in capsys.readouterr().err
    with (
        mock.patch("sys.stdin.isatty", return_value=True),
        mock.patch("builtins.input", side_effect=["y", "n"]),
    ):
        assert reset(root, "--all") == 0
    assert kept.exists()
    assert reset(root, "--delete-folders", "--yes") == 1
    assert kept.exists()
    assert reset(root, "--all", "--yes", "--delete-folders") == 0
    assert not own(config).exists()
    assert other.exists()  # not agbox's to judge: never deleted unnamed
