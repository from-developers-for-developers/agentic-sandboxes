# SPDX-License-Identifier: GPL-3.0-or-later
"""A second install (`agbox-dev`) is an instance of its own: its settings,
tokens, sandboxes, images and SSH hosts never meet the plain agbox's."""

from __future__ import annotations

import importlib
import os
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import credentials, generate, sshhost, sshlibs
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.cli import sshconnect
from tests.helpers import project

cli_main = importlib.import_module("agentic_sandboxes.cli.main")

CLAUDE = AGENTS["claude"]


def names(root: Path) -> dict[str, object]:
    config = cfg.find(root)
    return {
        "config": cfg.config_home(),
        "cache": cfg.cache_dir(),
        "state": config.state_dir,
        "libs": sshlibs.folder(),
        "keychain": credentials.keychain_service(),
        "project": generate.project_name(config),
        "image": generate.image_name(config, CLAUDE),
        "volumes": tuple(generate.home_volume_names(config, CLAUDE)),
        "ssh container": sshconnect.container_name(config, CLAUDE),
        "host prefix": sshhost.prefix(),
    }


def test_the_plain_agbox_keeps_its_names(tmp_path: Path) -> None:
    root = project(tmp_path, "app")
    plain = names(root)
    assert plain["keychain"] == "agbox"
    assert Path(str(plain["config"])).name == "agbox"
    assert str(plain["project"]).startswith("agbox-app-")
    assert str(plain["image"]).startswith("agbox/app-")
    assert plain["host prefix"] == "agbox-"


def test_a_second_instance_shares_nothing(tmp_path: Path) -> None:
    root = project(tmp_path, "app")
    plain = names(root)
    with mock.patch.dict(os.environ, {"AGBOX_INSTANCE": "dev"}):
        dev = names(root)
    for what, value in plain.items():
        assert dev[what] != value, what
    assert dev["keychain"] == "agbox-dev"
    assert str(dev["project"]).startswith("agbox-dev-app-")
    assert dev["host prefix"] == "agbox-dev-"


def test_global_settings_are_apart_too(tmp_path: Path) -> None:
    config = cfg.find(project(tmp_path))
    with mock.patch.object(cfg.Config, "is_global", new=True):
        plain = (config.image_prefix, generate.home_volume_names(config, CLAUDE))
        with mock.patch.dict(os.environ, {"AGBOX_INSTANCE": "dev"}):
            dev = (config.image_prefix, generate.home_volume_names(config, CLAUDE))
    assert plain[0] == "global" and dev[0] == "dev-global"
    assert set(plain[1]).isdisjoint(dev[1])


@pytest.mark.parametrize(
    "command, expected",
    [
        ("/x/bin/agbox-dev", "dev"),
        ("/x/bin/agentic-sandboxes-dev", "dev"),
        ("/x/bin/agbox", None),
        ("/x/bin/agbox-DEV", None),
    ],
)
def test_the_command_s_name_says_the_instance(
    command: str, expected: str | None
) -> None:
    with mock.patch.dict(os.environ):
        os.environ.pop("AGBOX_INSTANCE", None)
        cli_main._instance_from_command(command)
        assert os.environ.get("AGBOX_INSTANCE") == expected


def test_an_explicit_instance_wins(tmp_path: Path) -> None:
    with mock.patch.dict(os.environ, {"AGBOX_INSTANCE": "other"}):
        cli_main._instance_from_command("/x/bin/agbox-dev")
        assert os.environ["AGBOX_INSTANCE"] == "other"


@pytest.mark.parametrize("value", ["Dev", "a-b", "x" * 17, "../x"])
def test_an_odd_instance_is_refused(value: str) -> None:
    with (
        mock.patch.dict(os.environ, {"AGBOX_INSTANCE": value}),
        pytest.raises(cfg.ConfigError, match="AGBOX_INSTANCE"),
    ):
        cfg.config_home()


def test_ssh_connections_keep_the_instance(tmp_path: Path) -> None:
    with mock.patch.dict(os.environ, {"AGBOX_INSTANCE": "dev"}):
        name = sshhost.enable(cfg.find(project(tmp_path, "app")), cfg.SSH_GATEWAY)
        text = sshhost.client_config().read_text()
    assert name == "agbox-dev-app"
    assert "AGBOX_INSTANCE" in text
    # The plain agbox's ssh settings are untouched.
    assert not (cfg.config_home() / "ssh").exists()
