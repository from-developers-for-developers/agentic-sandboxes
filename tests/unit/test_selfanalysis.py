# SPDX-License-Identifier: GPL-3.0-or-later
"""The agent analyses its sandbox on the first start and after a change, and
is told which."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import selfanalysis
from agentic_sandboxes.agents import CLAUDE
from tests.helpers import edit_config, project


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return project(tmp_path)


def test_the_first_start_checks_everything_and_the_next_nothing(root: Path) -> None:
    config = cfg.load(root)
    why = selfanalysis.reason(config)
    assert why == selfanalysis.FIRST and "propose" in why
    assert selfanalysis.prompt(CLAUDE, why) == f"/agbox-self-analysis {why}"
    selfanalysis.record(config)
    assert selfanalysis.reason(cfg.load(root)) is None
    assert not (root / selfanalysis.STATE_NAME).exists()  # kept outside


def test_a_change_names_the_settings_and_their_values(root: Path) -> None:
    selfanalysis.record(cfg.load(root))
    edit_config(root, "install: []", "install: [apt-get install -y php]")
    why = selfanalysis.reason(cfg.load(root))
    assert why is not None
    assert "check only what these changes affect" in why
    assert 'install: [] -> ["apt-get install -y php"]' in why
    assert "outbound" not in why


def test_a_change_of_agbox_local_yaml_counts_too(root: Path) -> None:
    selfanalysis.record(cfg.load(root))
    (root / cfg.OVERRIDE_NAME).write_text("sandbox: {memory: 8g}\n")
    why = selfanalysis.reason(cfg.load(root))
    assert why is not None and cfg.OVERRIDE_NAME in why


def test_long_values_are_cut(root: Path) -> None:
    selfanalysis.record(cfg.load(root))
    edit_config(root, "install: []", f"install: [{'x' * 500}]")
    why = selfanalysis.reason(cfg.load(root))
    assert why is not None and "…" in why and "x" * 200 not in why


def test_it_can_be_turned_off_and_turning_it_on_is_no_change(root: Path) -> None:
    edit_config(root, "self_analysis: true", "self_analysis: false")
    assert selfanalysis.reason(cfg.load(root)) is None
    selfanalysis.record(cfg.load(root))
    edit_config(root, "self_analysis: false", "self_analysis: true")
    assert selfanalysis.reason(cfg.load(root)) is None


def test_self_analysis_must_be_true_or_false(root: Path) -> None:
    edit_config(root, "self_analysis: true", "self_analysis: sometimes")
    with pytest.raises(cfg.ConfigError, match="self_analysis"):
        cfg.load(root)


def test_a_record_from_before_the_groups_counts_as_a_first_start(
    tmp_path: Path,
) -> None:
    config = cfg.load(project(tmp_path))
    config.state_dir.mkdir(parents=True, exist_ok=True)
    old = {"agents": ["claude"], "outbound": "strict"}
    (config.state_dir / selfanalysis.STATE_NAME).write_text(json.dumps(old))
    assert (selfanalysis.reason(config) or "").startswith("first start")


def test_after_a_proposal_it_verifies_or_is_told_it_failed() -> None:
    why = selfanalysis.verify("sandbox.install + `make`")
    assert "applied your proposal (sandbox.install + `make`)" in why
    why = selfanalysis.failed("sandbox.image\n`nope`")
    assert "\n" not in why and "(sandbox.image `nope`)" in why
    assert "back as it was" in why and "ask them for it" in why
