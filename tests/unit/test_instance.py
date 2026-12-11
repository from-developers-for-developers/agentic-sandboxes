# SPDX-License-Identifier: GPL-3.0-or-later
"""A second install (`agbox-dev`) is an instance of its own: its settings,
tokens, sandboxes, images and SSH hosts never meet the plain agbox's."""

from __future__ import annotations

import importlib
import os
from pathlib import Path
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import (
    approval,
    credentials,
    generate,
    proposal,
    sshhost,
    sshlibs,
)
from agentic_sandboxes import config as cfg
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


DEV = {"AGBOX_INSTANCE": "dev"}


def test_a_second_instance_reads_its_own_settings_where_a_folder_has_them(
    tmp_path: Path,
) -> None:
    root = project(tmp_path, "app")
    shared = (root / cfg.CONFIG_NAME).read_text()
    (root / "agbox-dev.yaml").write_text(shared.replace("strict", "open", 1))
    (root / "agbox-dev.local.yaml").write_text("git:\n  identity:\n    name: Dev\n")
    plain = cfg.find(root)
    with mock.patch.dict(os.environ, DEV):
        dev = cfg.find(root)
    assert (plain.settings_name, plain.local_name) == (
        cfg.CONFIG_NAME,
        cfg.OVERRIDE_NAME,
    )
    assert (dev.settings_name, dev.local_name) == (
        "agbox-dev.yaml",
        "agbox-dev.local.yaml",
    )
    assert plain.texts[cfg.CONFIG_NAME] == shared
    assert dev.texts[cfg.CONFIG_NAME] != shared
    assert dev.git_identity.get("name") == "Dev"
    assert plain.git_identity.get("name") != "Dev"


def test_without_its_own_files_a_second_instance_reads_the_plain_ones(
    tmp_path: Path,
) -> None:
    root = project(tmp_path, "app")
    (root / "agbox-dev.local.yaml").write_text("git:\n  identity:\n    name: Dev\n")
    with mock.patch.dict(os.environ, DEV):
        dev = cfg.find(root)
    # Each file on its own: agbox.yaml, with the instance's own local file.
    assert (dev.settings_name, dev.local_name) == (
        cfg.CONFIG_NAME,
        "agbox-dev.local.yaml",
    )


def test_a_folder_with_only_an_instance_s_settings_is_that_instance_s(
    tmp_path: Path,
) -> None:
    root = project(tmp_path, "app")
    (root / cfg.CONFIG_NAME).rename(root / "agbox-dev.yaml")
    inside = root / "src"
    inside.mkdir()
    with mock.patch.dict(os.environ, DEV):
        assert cfg.find(inside).root == root
    # The plain agbox never reads agbox-dev.yaml.
    assert cfg.settings_file(root) is None
    assert not cfg.has_settings(inside) or cfg.find(inside).is_global


def test_every_instance_s_settings_are_read_only_in_any_sandbox(
    tmp_path: Path,
) -> None:
    root = project(tmp_path, "app")
    for name in ("agbox-dev.yaml", "agbox-dev.local.yaml", "agbox-x.yaml"):
        (root / name).write_text((root / cfg.CONFIG_NAME).read_text())
    (root / "agbox-notes.txt").write_text("")
    config = cfg.find(root)  # the plain agbox
    text, _ = generate.dockerfile(config, CLAUDE, "debian:bookworm-slim")
    path = generate.write_all(config, CLAUDE, dockerfile_text=text, networks=[])
    volumes = yaml.safe_load(path.read_text())["services"]["claude"]["volumes"]
    mounted = {
        Path(v["source"]).name
        for v in volumes
        if isinstance(v, dict)
        and v.get("read_only")
        and v["source"] == v["target"]
        and Path(v["source"]).parent == root
    }
    names = {cfg.CONFIG_NAME, "agbox-dev.yaml", "agbox-dev.local.yaml", "agbox-x.yaml"}
    assert names <= mounted
    assert "agbox-notes.txt" not in mounted


def test_approval_shows_and_approves_the_instance_s_own_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project(tmp_path, "app")
    (root / "agbox-dev.yaml").write_text((root / cfg.CONFIG_NAME).read_text())
    with mock.patch.dict(os.environ, DEV):
        config = cfg.find(root)
        with pytest.raises(cfg.ConfigError, match="not started"):
            approval.check(config, interactive=False, remotes=[])
        assert "--- agbox-dev.yaml" in capsys.readouterr().err
        written = (root / "agbox-dev.yaml").read_text()
        assert approval.approve_written(config, written)
        assert approval.is_approved(cfg.find(root))
    # The plain agbox's approvals are its own.
    assert not approval.is_approved(cfg.find(root))


def test_an_edit_goes_to_the_file_in_use(tmp_path: Path) -> None:
    root = project(tmp_path, "app")
    plain = (root / cfg.CONFIG_NAME).read_text()
    (root / "agbox-dev.yaml").write_text(plain)
    with mock.patch.dict(os.environ, DEV):
        applied = proposal.apply(
            cfg.find(root), proposal.Proposal(install=[proposal.Entry("make", "b")])
        )
        assert applied.config.install == ["make"]
        assert "make" in (root / "agbox-dev.yaml").read_text()
    assert (root / cfg.CONFIG_NAME).read_text() == plain
    assert cfg.find(root).install == []


def test_ssh_lookup_accepts_an_instance_s_own_settings(tmp_path: Path) -> None:
    root = project(tmp_path, "app")
    with mock.patch.dict(os.environ, DEV):
        name = sshhost.enable(cfg.find(root), cfg.SSH_GATEWAY)
        (root / cfg.CONFIG_NAME).rename(root / "agbox-dev.yaml")
        assert sshhost.lookup(name)[0] == root
