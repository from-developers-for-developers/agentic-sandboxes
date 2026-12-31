# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from unittest import mock

from agentic_sandboxes import hidden
from tests.helpers import touch

# A tree with every case the patterns tell apart.
PATHS = (
    ".env",
    "frontend/.env",
    ".env.example",
    "config/gcp.json",
    "a/config/gcp.json",
    "secrets/k",
    "storage/logs/x.log",
    "node_modules/p/.env",
    "vendor/p/.env",
)
PATTERNS = [".env", "config/*.json", "secrets/", "storage/logs/"]


def relative(root: Path, paths: Iterable[Path]) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in paths)


def test_name_patterns_match_at_any_depth_and_slash_patterns_from_root(
    tmp_path: Path,
) -> None:
    for rel in (*PATHS, ".git/.env"):
        touch(tmp_path, rel)
    files, dirs = hidden.resolve(tmp_path, PATTERNS)
    assert relative(tmp_path, files) == [".env", "config/gcp.json", "frontend/.env"]
    assert relative(tmp_path, dirs) == ["secrets", "storage/logs"]


def test_a_list_of_files_matches_as_the_folder_holding_them_does() -> None:
    assert hidden.match(PATHS, PATTERNS) == (
        [".env", "config/gcp.json", "frontend/.env"],
        ["secrets", "storage/logs"],
    )


def test_the_shared_folder_is_searched_but_never_hidden_whole(tmp_path: Path) -> None:
    paths = [".agbox/shared/.env", ".agbox/shared/a"]
    for rel in paths:
        touch(tmp_path, rel)
    patterns = [".env", ".*/"]
    assert hidden.match(paths, patterns) == ([".agbox/shared/.env"], [])
    files, dirs = hidden.resolve(tmp_path, patterns)
    assert (relative(tmp_path, files), dirs) == ([".agbox/shared/.env"], [])


def test_a_list_hides_every_spelling() -> None:
    """The clone's disk tells `.ENV` from `.env`: both are hidden."""
    assert hidden.match([".ENV", "Secrets/k", ".env"], [".env", "secrets/"]) == (
        [".ENV", ".env"],
        ["Secrets"],
    )


def test_a_list_folder_counts_as_one_with_or_without_files() -> None:
    assert hidden.match([], ["secrets/"], folders=["app/secrets"]) == (
        [],
        ["app/secrets"],
    )
    assert hidden.match(["secrets"], ["secrets/"]) == ([], [])


def test_a_listed_environment_or_hidden_folder_is_not_searched() -> None:
    paths = ["tools/pyvenv.cfg", "tools/lib/.env", "app/.env", "secrets/.env"]
    assert hidden.match(paths, [".env", "secrets/"]) == (["app/.env"], ["secrets"])


def test_without_patterns_nothing_is_hidden() -> None:
    assert hidden.match(PATHS, []) == ([], [])


def test_trailing_slash_only_matches_folders(tmp_path: Path) -> None:
    touch(tmp_path, "secrets")
    assert hidden.resolve(tmp_path, ["secrets/"]) == ([], [])


def test_hidden_folder_is_not_searched(tmp_path: Path) -> None:
    touch(tmp_path, "secrets/.env")
    files, dirs = hidden.resolve(tmp_path, [".env", "secrets/"])
    assert (relative(tmp_path, files), relative(tmp_path, dirs)) == ([], ["secrets"])


def test_an_environment_is_not_searched_whatever_its_name(tmp_path: Path) -> None:
    touch(tmp_path, "tools/pyvenv.cfg")
    touch(tmp_path, "tools/lib/.env")
    touch(tmp_path, "app/.env")
    assert hidden.resolve(tmp_path, [".env"])[0] == [tmp_path / "app" / ".env"]


def test_a_folder_that_ignores_case_is_walked_ignoring_it(tmp_path: Path) -> None:
    touch(tmp_path, ".ENV")
    assert hidden.resolve(tmp_path, [".env"]) == ([], [])
    with mock.patch.object(hidden, "case_insensitive", return_value=True):
        assert hidden.resolve(tmp_path, [".env"]) == ([tmp_path / ".ENV"], [])
