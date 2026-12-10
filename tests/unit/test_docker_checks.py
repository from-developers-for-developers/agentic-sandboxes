# SPDX-License-Identifier: GPL-3.0-or-later
"""Whether Docker is ready, as `agbox init` shows it first."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from unittest import mock

from agentic_sandboxes import docker


def checks(answers: dict[str, str | None], memory: int | None = 8 * 2**30) -> list:
    def output(args: list[str]) -> str | None:
        return answers.get(args[1])

    with (
        mock.patch("shutil.which", return_value="/usr/bin/docker"),
        mock.patch.object(docker, "_checked", side_effect=output),
        mock.patch.object(docker, "memory_total", return_value=memory),
    ):
        return docker.checks()


def test_a_ready_docker_passes_every_check() -> None:
    found = checks({"info": "27.3.1", "compose": "v2.29.7"})
    assert [c.ok for c in found] == [True, True, True]
    assert found[1].text == "Docker Compose 2.29.7"


def test_each_problem_says_how_to_fix_it() -> None:
    with mock.patch("shutil.which", return_value=None):
        (missing,) = docker.checks()
    assert not missing.ok and "install Docker Desktop" in missing.text
    (stopped,) = checks({"info": None})
    assert not stopped.ok and "start Docker Desktop" in stopped.text
    found = checks({"info": "27", "compose": "1.29.2"}, memory=2 * 2**30)
    assert [c.ok for c in found] == [True, False, False]
    assert "Compose v2" in found[1].text
    assert "at least 4 GiB" in found[2].text


def test_removing_skips_what_is_gone_and_frees_a_network_first() -> None:
    import subprocess

    calls: list[list[str]] = []

    def quiet(args: list[str]) -> subprocess.CompletedProcess:
        calls.append(args)
        if args[:3] == ["docker", "image", "rm"]:
            return subprocess.CompletedProcess(args, 1, "", "Error: No such image: x")
        if args[:3] == ["docker", "volume", "rm"]:
            return subprocess.CompletedProcess(args, 1, "", "volume is in use")
        return subprocess.CompletedProcess(args, 0, "", "")

    with (
        mock.patch.object(docker, "_quiet", side_effect=quiet),
        mock.patch.object(docker, "_network_containers", return_value=["mysql"]),
    ):
        assert docker.remove("image", ["x"]) == []
        assert docker.remove("volume", ["v"]) == ["v: volume is in use"]
        assert docker.remove("network", ["n"]) == []
    assert ["docker", "network", "disconnect", "-f", "n", "mysql"] in calls


DESKTOP = "Docker Desktop 4.56.0 (214940)|2025-12-12T14:50:40.000000000+00:00"
STORE = "Library/Group Containers/group.com.docker/settings-store.json"


def desktop(
    home: Path,
    version: str | None = DESKTOP,
    today: date = date(2026, 1, 10),
    socket: Path | None = None,
) -> list[str]:
    with (
        mock.patch.object(docker, "_checked", return_value=version),
        mock.patch.object(Path, "home", return_value=home),
        mock.patch.object(docker, "cache_dir", return_value=home / ".cache/agbox"),
        mock.patch.object(docker, "config_home", return_value=home / ".config/agbox"),
    ):
        return docker.desktop_warnings(socket, today)


def settings(home: Path, shares: list[str], name: str = STORE) -> None:
    key = "FilesharingDirectories" if name == STORE else "filesharingDirectories"
    (home / name).parent.mkdir(parents=True, exist_ok=True)
    (home / name).write_text(json.dumps({key: shares}))


def test_sharing_the_home_folder_says_what_to_share_instead(tmp_path: Path) -> None:
    home = tmp_path / "Users" / "me"
    # Not /private: on macOS the test's own folder is under it.
    settings(home, [str(tmp_path / "Users"), "/Volumes"])
    socket = home / "Library/Group Containers/op/t/agent.sock"
    (found,) = desktop(home, socket=socket)
    assert f"shares {tmp_path / 'Users'} with its VM" in found
    assert "/Volumes" not in found  # not around your home folder
    assert (
        "Share only your projects' folders, ~/.cache/agbox, ~/.config/agbox/outbound "
        "and ~/Library/Group Containers/op/t (Settings" in found
    )


def test_sharing_only_some_folders_passes(tmp_path: Path) -> None:
    home = tmp_path / "me"
    settings(home, [str(home / "Work"), str(home / ".cache/agbox"), "/Volumes"])
    assert desktop(home) == []


def test_an_older_settings_file_is_read_too(tmp_path: Path) -> None:
    home = tmp_path / "me"
    settings(
        home, [str(home)], "Library/Group Containers/group.com.docker/settings.json"
    )
    (found,) = desktop(home)
    assert f"shares {home} with its VM" in found


def test_settings_that_cant_be_read_warn_of_nothing(tmp_path: Path) -> None:
    home = tmp_path / "me"
    assert desktop(home) == []  # none
    (home / STORE).parent.mkdir(parents=True)
    (home / STORE).write_text("{not json")
    assert desktop(home) == []
    (home / STORE).write_text(json.dumps({"FilesharingDirectories": "/"}))
    assert desktop(home) == []
    (home / STORE).write_text("[" * 200_000)
    assert desktop(home) == []


def test_an_old_docker_desktop_is_told_to_update(tmp_path: Path) -> None:
    (found,) = desktop(tmp_path, today=date(2026, 12, 10))
    assert found.startswith("Docker Desktop 4.56.0 (214940) was built on 2025-12-12")
    assert "update it" in found
    assert desktop(tmp_path, today=date(2026, 6, 1)) == []
    assert desktop(tmp_path, version="Docker Desktop 4.56.0|soon") == []


def test_other_engines_are_left_alone(tmp_path: Path) -> None:
    settings(tmp_path, [str(tmp_path)])  # left behind by an uninstalled Desktop
    old = "Docker Engine - Community|2020-01-01T00:00:00.000000000+00:00"
    assert desktop(tmp_path, version=old, today=date(2026, 12, 10)) == []
    assert desktop(tmp_path, version=None) == []


def test_init_shows_them_with_the_other_checks() -> None:
    with mock.patch.object(docker, "desktop_warnings", return_value=["old"]):
        found = checks({"info": "29.1.3", "compose": "v2.40.3"})
    assert [(c.ok, c.text) for c in found][-1] == (False, "old")
