# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

from agentic_sandboxes import detect
from tests.helpers import SAIL_COMPOSE, touch


def test_detects_the_stack(tmp_path: Path) -> None:
    touch(tmp_path, "docker-compose.yml", SAIL_COMPOSE)
    compose = detect.compose(tmp_path)
    assert compose is not None
    app = compose.app()
    assert app is not None
    assert app.name == "app"
    by_name = {s.name: s for s in compose.services}
    assert by_name["app"].sees_folder
    assert not by_name["mysql"].sees_folder  # one file from vendor/ only
    assert by_name["mysql"].is_data
    assert not by_name["mailpit"].is_data


def test_detects_agents_by_their_folders(tmp_path: Path) -> None:
    touch(tmp_path, ".claude/settings.json", "{}")
    touch(tmp_path, "AGENTS.md", "")  # read by many agents: no sign of Codex
    assert detect.agents(tmp_path) == {"claude": [".claude"], "codex": []}
    touch(tmp_path, ".codex/config.toml", "")
    assert detect.agents(tmp_path) == {"claude": [".claude"], "codex": [".codex"]}


def test_detects_secrets(tmp_path: Path) -> None:
    touch(tmp_path, ".env", "X=1")
    touch(tmp_path, "frontend/.env", "X=1")
    touch(tmp_path, ".env.example", "X=")
    touch(
        tmp_path,
        "config/gcp.json",
        '{"type": "service_account", "private_key": "-----"}',
    )
    touch(tmp_path, "config/app.json", '{"name": "x"}')
    touch(tmp_path, "storage/oauth-private.key", "k")
    touch(tmp_path, "vendor/x/test.key", "k")
    secrets = {s.pattern: s for s in detect.secrets(tmp_path)}
    assert secrets[".env"].found == [".env", "frontend/.env"]
    assert secrets["*.key"].found == ["storage/oauth-private.key"]  # not vendor/
    assert "config/gcp.json" in secrets
    assert "config/app.json" not in secrets
    assert not any(".env.example" in pattern for pattern in secrets)


def test_copies_in_worktrees_are_proposed_by_name(tmp_path: Path) -> None:
    secret = '{"private_key": "-----"}'
    for tree in ("", "wt/a/", "wt/b/"):
        touch(tmp_path, f"{tree}.env.local", "X=1")
        touch(tmp_path, f"{tree}auth.json", "{}")
        touch(tmp_path, f"{tree}config/gcp.json", secret)
    touch(tmp_path, "config/settings.json", secret)
    touch(tmp_path, ".claude/settings.json", "{}")
    secrets = {s.pattern: s for s in detect.secrets(tmp_path)}
    assert secrets[".env.local"].found == [
        ".env.local",
        "wt/a/.env.local",
        "wt/b/.env.local",
    ]
    assert len(secrets["auth.json"].found) == 3
    assert len(secrets["gcp.json"].found) == 3
    # Another settings.json holds no secret: only this one is hidden.
    assert "config/settings.json" in secrets
    assert "settings.json" not in secrets
    assert not any(p.startswith("wt/") for p in secrets)


def test_the_secrets_walk_stops_at_its_limit(tmp_path: Path) -> None:
    for folder in ("a", "b", "c", "d"):
        for index in range(3):
            touch(tmp_path, f"{folder}/f{index}.txt")
    visited: list[str] = []
    walk = os.walk

    def counting(top: Path) -> Iterator[tuple[str, list[str], list[str]]]:
        for entry in walk(top):
            visited.append(entry[0])
            yield entry

    with mock.patch.object(detect.os, "walk", side_effect=counting):
        detect.secrets(tmp_path, limit=4)
    # The root, a/, b/ (where the limit is passed) and c/, where the walk
    # stops; never d/.
    assert len(visited) == 4
