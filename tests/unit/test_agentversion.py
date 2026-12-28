# SPDX-License-Identifier: GPL-3.0-or-later
"""Which version of the agent an image gets, and when a newer one is asked for."""

from __future__ import annotations

import os
import time
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import agentversion, docker, generate
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import sandbox
from agentic_sandboxes.errors import AgboxError
from tests.helpers import edit_config, project


@pytest.fixture
def fetch() -> Iterator[mock.MagicMock]:
    with mock.patch.object(agentversion, "_fetch", return_value="2.1.358\n") as f:
        yield f


def test_the_latest_is_asked_for_once_a_day_for_every_folder(
    fetch: mock.MagicMock,
) -> None:
    assert agentversion.latest(CLAUDE) == agentversion.latest(CLAUDE) == "2.1.358"
    assert fetch.call_count == 1
    fetch.return_value = "2.1.359"
    assert agentversion.latest(CLAUDE, now=True) == "2.1.359"  # agbox upgrade
    fetch.return_value = "2.1.360"
    assert agentversion.latest(CLAUDE) == "2.1.359"
    day_ago = time.time() - agentversion.CHECK_SECONDS - 1
    os.utime(agentversion._file(CLAUDE), (day_ago, day_ago))
    assert agentversion.latest(CLAUDE) == "2.1.360"


@pytest.mark.parametrize("answer", ["", "<html>", "2.1.3; rm -rf /", "latest", "1"])
def test_only_a_version_is_taken(fetch: mock.MagicMock, answer: str) -> None:
    fetch.return_value = answer
    with pytest.raises(AgboxError, match="did not answer"):
        agentversion.latest(CLAUDE)
    assert agentversion.known(CLAUDE) is None


def recipe_labels(config: cfg.Config, version: str | None) -> dict[str, str]:
    """The labels of an image built now, with that version of the agent."""
    text, _ = generate.dockerfile(config, CLAUDE, "base", "sha256:b", {}, version)
    found = {}
    for line in text.splitlines():
        if line.startswith("LABEL agbox."):
            name, value = line.removeprefix("LABEL ").split("=", 1)
            found[name] = value.strip('"')
    return found


@pytest.fixture
def config(tmp_path: Path) -> Iterator[cfg.Config]:
    root = project(tmp_path)
    found = cfg.load(root)
    found.state_dir.mkdir(parents=True, exist_ok=True)
    (found.state_dir / "claude.Dockerfile").write_text("")
    with (
        mock.patch.object(docker, "resolve_base", return_value="base"),
        mock.patch.object(docker, "image_id", return_value="sha256:b"),
        mock.patch.object(
            docker, "image_labels", return_value=recipe_labels(found, "2.1.337")
        ),
    ):
        yield found


def test_a_newer_version_rebuilds_the_image(
    config: cfg.Config, fetch: mock.MagicMock
) -> None:
    version = sandbox._version(config, CLAUDE)
    assert version == "2.1.358"
    reason = sandbox._outdated(config, CLAUDE, version)
    assert reason is not None
    assert reason.startswith("Claude Code 2.1.337 -> 2.1.358")
    assert sandbox._outdated(config, CLAUDE, "2.1.337") is None
    # A sandbox SSH apps use, running since before the release, stays current.
    assert sandbox._outdated(config, CLAUDE) is None


def test_with_upgrade_off_the_image_keeps_its_version(
    config: cfg.Config, fetch: mock.MagicMock
) -> None:
    edit_config(config.root, "upgrade: true", "upgrade: false")
    config = cfg.load(config.root)
    assert sandbox._version(config, CLAUDE) == "2.1.337"
    fetch.assert_not_called()
    # No image yet: there is no version to keep.
    with mock.patch.object(docker, "image_labels", return_value=None):
        assert sandbox._version(config, CLAUDE) == "2.1.358"
    edit_config(config.root, "upgrade: false", "upgrade: sometimes")
    with pytest.raises(cfg.ConfigError, match=r"agent\.upgrade"):
        cfg.load(config.root)


def test_offline_it_goes_on_with_what_the_image_has(
    config: cfg.Config, capsys: pytest.CaptureFixture[str]
) -> None:
    assert sandbox._version(config, CLAUDE) == "2.1.337"
    assert "using 2.1.337" in capsys.readouterr().err


def test_a_failed_upgrade_does_not_stop_the_start(
    config: cfg.Config, capsys: pytest.CaptureFixture[str]
) -> None:
    with mock.patch.object(sandbox, "_build", return_value=1):
        sandbox._rebuild(config, CLAUDE, "2.1.358")
        assert "was not upgraded" in capsys.readouterr().err
        # Anything else missing from the image does.
        config.install = ["make"]
        with pytest.raises(AgboxError, match="the rebuild failed"):
            sandbox._rebuild(config, CLAUDE, "2.1.358")


def test_agbox_upgrade_builds_the_latest_whatever_the_setting(
    config: cfg.Config, fetch: mock.MagicMock, capsys: pytest.CaptureFixture[str]
) -> None:
    config.upgrade = False
    with (
        mock.patch.object(sandbox, "_check_build"),
        mock.patch.object(sandbox, "_build", return_value=0) as build,
    ):
        assert sandbox.upgrade(config, CLAUDE) == 0
        build.assert_called_once_with(config, CLAUDE, "2.1.358")
        assert "Claude Code 2.1.337 -> 2.1.358" in capsys.readouterr().out
        fetch.return_value = "2.1.337"
        assert sandbox.upgrade(config, CLAUDE) == 0
        assert "nothing to do" in capsys.readouterr().out
        assert build.call_count == 1
        fetch.return_value = "2.1.358"
        build.return_value = 1
        with pytest.raises(AgboxError, match="as it was"):
            sandbox.upgrade(config, CLAUDE)


@pytest.mark.parametrize(
    ("now", "tags", "removed"),
    [("new", "[]", True), ("new", "[mine:1]", False), ("old", "[]", False)],
)
def test_only_an_image_nothing_names_is_removed(
    now: str, tags: str, removed: bool
) -> None:
    answer = mock.Mock(returncode=0, stdout=f"{tags}\n")
    with (
        mock.patch.object(docker, "image_id", return_value=now),
        mock.patch.object(docker, "_quiet", return_value=answer) as run,
    ):
        docker.remove_replaced("old", "img")
        docker.remove_replaced(None, "img")
    commands = [call.args[0] for call in run.call_args_list]
    assert (["docker", "image", "rm", "old"] in commands) is removed
