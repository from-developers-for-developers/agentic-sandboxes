# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox blocked` shows what the sandbox wrote without letting it drive the
terminal."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import docker
from agentic_sandboxes.cli import domains
from tests.helpers import project


def test_host_names_are_shown_with_control_characters_escaped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = cfg.load(project(tmp_path))
    log = "1700000000 evil\x1b[2J.io\n1700000001 github.com\n"
    with (
        mock.patch.object(docker, "running_containers", return_value=[("c1", "n")]),
        mock.patch.object(
            domains.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 0, log, ""),
        ),
    ):
        assert domains.blocked(config) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "evil\\x1b[2J.io" in out
    assert "github.com" in out
