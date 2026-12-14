# SPDX-License-Identifier: GPL-3.0-or-later
"""--verbose: the steps of a start and the docker commands, on stderr."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import docker, hidden, progress


@pytest.fixture
def verbose(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(progress.VARIABLE, "1")


def test_quiet_without_verbose(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for value in (None, "", "0"):
        if value is None:
            monkeypatch.delenv(progress.VARIABLE, raising=False)
        else:
            monkeypatch.setenv(progress.VARIABLE, value)
        with progress.step("building"):
            progress.command(["docker", "ps"])
    assert capsys.readouterr().err == ""


@pytest.mark.usefixtures("verbose")
def test_a_step_says_when_it_begins_and_how_long_it_took(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with progress.step("building"):
        pass
    begun, ended = capsys.readouterr().err.splitlines()
    assert begun.startswith("agbox: [") and begun.endswith("] building...")
    assert ended.endswith("] building: 0.0s")


@pytest.mark.usefixtures("verbose")
def test_a_step_that_fails_still_says_how_long_it_took(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(RuntimeError), progress.step("building"):
        raise RuntimeError
    assert "building: " in capsys.readouterr().err


@pytest.mark.usefixtures("verbose")
def test_docker_commands_are_shown_quoted_and_long_ones_cut(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with mock.patch("subprocess.run") as run:
        run.return_value.returncode = 1
        docker.image_id("my image")
        docker._quiet(["docker", "run", "x" * 1000])
    lines = capsys.readouterr().err.splitlines()
    assert lines[0].endswith("$ docker image inspect 'my image' --format '{{.Id}}'")
    assert lines[1].endswith(" [...]")
    assert len(lines[1]) < progress.COMMAND_SHOWN + 40


@pytest.mark.usefixtures("verbose")
def test_the_search_for_hidden_files_is_timed_once_per_start(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".env").write_text("", encoding="utf-8")
    with hidden.snapshot():
        hidden.resolve(tmp_path, [".env"])
        hidden.resolve(tmp_path, [".env"])
    err = capsys.readouterr().err
    assert err.count(f"searching {tmp_path} for hidden files...") == 1
    assert "hidden: 1 file(s), 0 folder(s)" in err
