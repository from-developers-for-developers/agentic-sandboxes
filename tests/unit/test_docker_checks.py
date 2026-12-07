# SPDX-License-Identifier: GPL-3.0-or-later
"""Whether Docker is ready, as `agbox init` shows it first."""

from __future__ import annotations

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
