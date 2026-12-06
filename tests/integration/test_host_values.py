# SPDX-License-Identifier: GPL-3.0-or-later
"""host_values run real shell commands on this machine, in agbox's settings
folder (never in the folder the agent can write to)."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentic_sandboxes import config as cfg
from tests.helpers import project


def with_values(root: Path, values: dict[str, str]) -> cfg.Config:
    config = cfg.load(root)
    config.host_values = values
    return config


def test_runs_on_the_host_outside_the_folder(tmp_path: Path) -> None:
    root = project(tmp_path)
    (root / "v.txt").write_text("planted by the agent\n")
    config = with_values(root, {"V": "echo 1.2.3", "W": "pwd"})
    values = cfg.read_host_values(config)
    assert values["V"] == "1.2.3"
    assert Path(values["W"]).resolve() == cfg.config_home().resolve()
    with pytest.raises(cfg.ConfigError):
        cfg.read_host_values(with_values(root, {"V": "cat v.txt"}))


@pytest.mark.parametrize("command", ["false", "printf ''", "printf 'a\\nb'"])
def test_failures_and_empty_or_multiline_output_are_refused(
    tmp_path: Path, command: str
) -> None:
    config = with_values(project(tmp_path), {"V": command})
    with pytest.raises(cfg.ConfigError):
        cfg.read_host_values(config)
