# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from unittest import mock

from agentic_sandboxes import gitguard, hidden
from tests.helpers import touch


def relative(root: Path, paths: Iterable[Path]) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in paths)


def test_name_patterns_match_at_any_depth_and_slash_patterns_from_root(
    tmp_path: Path,
) -> None:
    for rel in (
        ".env",
        "frontend/.env",
        ".env.example",
        "config/gcp.json",
        "a/config/gcp.json",
        "secrets/k",
        "storage/logs/x.log",
        "node_modules/p/.env",
        ".git/.env",
        "vendor/p/.env",
    ):
        touch(tmp_path, rel)
    files, dirs = hidden.resolve(
        tmp_path, [".env", "config/*.json", "secrets/", "storage/logs/"]
    )
    assert relative(tmp_path, files) == [".env", "config/gcp.json", "frontend/.env"]
    assert relative(tmp_path, dirs) == ["secrets", "storage/logs"]


def test_trailing_slash_only_matches_folders(tmp_path: Path) -> None:
    touch(tmp_path, "secrets")
    assert hidden.resolve(tmp_path, ["secrets/"]) == ([], [])


def test_hidden_folder_is_not_searched(tmp_path: Path) -> None:
    touch(tmp_path, "secrets/.env")
    files, dirs = hidden.resolve(tmp_path, [".env", "secrets/"])
    assert (relative(tmp_path, files), relative(tmp_path, dirs)) == ([], ["secrets"])


def test_a_snapshot_walks_the_folder_once(tmp_path: Path) -> None:
    touch(tmp_path, "a/.env")

    @hidden.snapshotted
    def twice() -> tuple[list[Path], list[Path]]:
        first = hidden.resolve(tmp_path, [".env"])
        touch(tmp_path, "b/.env")  # not seen: the same walk serves the rest
        assert hidden.resolve(tmp_path, [".env"]) == first
        return first

    assert twice()[0] == [tmp_path / "a" / ".env"]
    assert len(hidden.resolve(tmp_path, [".env"])[0]) == 2  # outside: fresh


def test_an_environment_is_not_searched_whatever_its_name(tmp_path: Path) -> None:
    touch(tmp_path, "tools/pyvenv.cfg")
    touch(tmp_path, "tools/lib/.env")
    touch(tmp_path, "app/.env")
    assert hidden.resolve(tmp_path, [".env"])[0] == [tmp_path / "app" / ".env"]


def test_a_snapshot_finds_the_git_directories_once(tmp_path: Path) -> None:
    from agentic_sandboxes import gitguard

    touch(tmp_path, "a/.git/HEAD")

    @hidden.snapshotted
    def twice() -> list[Path]:
        first = gitguard.git_dirs(tmp_path)
        touch(tmp_path, "b/.git/HEAD")  # not seen: the same walk serves the rest
        assert gitguard.git_dirs(tmp_path) == first
        return first

    assert twice() == [tmp_path / "a" / ".git"]
    assert len(gitguard.git_dirs(tmp_path)) == 2  # outside: fresh


def test_git_directories_in_hidden_folders_are_not_searched(tmp_path: Path) -> None:
    from agentic_sandboxes import gitguard

    touch(tmp_path, "trees/a/.git/HEAD")
    touch(tmp_path, "keep/.git/HEAD")
    found = gitguard.git_dirs(tmp_path, [tmp_path / "trees"])
    assert found == [tmp_path / "keep" / ".git"]
    assert len(gitguard.git_dirs(tmp_path)) == 2


def test_a_start_finds_the_git_directories_once(tmp_path: Path) -> None:
    from agentic_sandboxes import config as cfg
    from agentic_sandboxes import generate

    touch(
        tmp_path,
        "agbox.yaml",
        "agent:\n  use: [claude]\nsecurity:\n  hidden: [trees/]\n",
    )
    touch(tmp_path, "trees/a/.git/HEAD")
    touch(tmp_path, "keep/.git/HEAD")
    config = cfg.load(tmp_path)
    with (
        mock.patch.object(gitguard, "_git_dirs", wraps=gitguard._git_dirs) as walk,
        hidden.snapshot(),
    ):
        generate.git_protected(tmp_path, gitguard.hidden_folders(config))
        gitguard.findings(tmp_path, gitguard.hidden_folders(config))
    assert walk.call_count == 1
