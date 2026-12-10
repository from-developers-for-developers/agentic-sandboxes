# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from agentic_sandboxes import hidden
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
