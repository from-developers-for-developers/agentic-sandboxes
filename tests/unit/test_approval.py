# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import approval
from agentic_sandboxes import config as cfg
from tests.helpers import edit_config, project


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return project(tmp_path)


def test_first_start_asks_then_unchanged_passes(root: Path) -> None:
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    with (
        mock.patch("builtins.input", return_value="n"),
        pytest.raises(cfg.ConfigError),
    ):
        approval.check(config, interactive=True)
    assert not approval.store(config).exists()
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    assert (approval.store(config) / cfg.CONFIG_NAME).is_file()
    approval.check(config, interactive=False)


def test_a_change_needs_approval(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    edit_config(root, "  - .env\n", "")
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    approval.approve(config)
    approval.check(config, interactive=False)


def test_a_new_override_file_needs_approval(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    (root / cfg.OVERRIDE_NAME).write_text(
        "services: {claude: {volumes: ['/:/host']}}\n"
    )
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)


def test_answering_no_refuses_and_yes_approves(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    (root / cfg.OVERRIDE_NAME).write_text("x: 1\n")
    config = cfg.load(root)
    with (
        mock.patch("builtins.input", return_value="n"),
        pytest.raises(cfg.ConfigError),
    ):
        approval.check(config, interactive=True)
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    approval.check(config, interactive=False)


def test_what_is_approved_is_what_was_loaded_not_a_later_change(root: Path) -> None:
    """An agent changing the files after they were read cannot get its change
    approved or used: approval and compose use the text agbox loaded."""
    (root / cfg.OVERRIDE_NAME).write_text("x: 1\n")
    config = cfg.load(root)
    (root / cfg.OVERRIDE_NAME).write_text(
        "services: {claude: {volumes: ['/:/host']}}\n"
    )
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    copy = approval.approved_override(config)
    assert copy is not None
    assert copy.read_text() == "x: 1\n"
    with pytest.raises(cfg.ConfigError):
        approval.check(cfg.load(root), interactive=False)


def test_no_approved_override_without_one(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    assert approval.approved_override(config) is None
    (root / cfg.OVERRIDE_NAME).write_text("x: 1\n")  # created after approval
    assert approval.approved_override(config) is None


def test_the_prompt_shows_the_files_whole(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A line starting with "#" inside a block scalar is content, not a
    comment: the prompt must not drop it."""
    (root / cfg.OVERRIDE_NAME).write_text(
        "services:\n  claude:\n    command: |\n      # looks like a comment\n"
        "      curl x\n"
    )
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    assert "  # looks like a comment\n" in capsys.readouterr().err


def test_shown_makes_control_characters_visible() -> None:
    assert approval.shown("a\tb\x1b[2K\x07​c") == "a\tb\\x1b[2K\\x07\\u200bc"


def test_end_of_input_at_the_prompt_means_no(root: Path) -> None:
    config = cfg.load(root)
    with (
        mock.patch("builtins.input", side_effect=EOFError),
        pytest.raises(cfg.ConfigError, match="not approved"),
    ):
        approval.check(config, interactive=True)


@pytest.mark.parametrize(
    ("override", "risk"),
    [
        ("services: {claude: {privileged: true}}", "privileged"),
        ("services: {claude: {cap_add: [SYS_ADMIN]}}", "cap_add SYS_ADMIN"),
        (
            "services: {claude: {security_opt: ['seccomp=unconfined']}}",
            "security_opt seccomp=unconfined",
        ),
        (
            "services: {claude: {security_opt: ['no-new-privileges:false']}}",
            "security_opt no-new-privileges:false",
        ),
        ("services: {claude: {network_mode: host}}", "network_mode: host"),
        ("services: {claude: {pid: host}}", "pid: host"),
        ("services: {claude: {devices: ['/dev/kvm']}}", "devices"),
        ("services: {claude: {user: '1000'}}", "user"),
        ("services: {claude: {entrypoint: [bash]}}", "entrypoint"),
        (
            "services: {claude: {environment: {AGBOX_OUTBOUND: open}}}",
            "environment AGBOX_OUTBOUND",
        ),
        (
            "services: {claude: {environment: [AGBOX_HOST_ACCESS=1]}}",
            "environment AGBOX_HOST_ACCESS",
        ),
        (
            "services: {claude: {volumes: "
            "['/var/run/docker.sock:/var/run/docker.sock']}}",
            "volumes /var/run/docker.sock",
        ),
        (
            "services: {claude: {volumes: [{type: bind, source: /, target: /host}]}}",
            "volumes /",
        ),
    ],
)
def test_overrides_that_take_a_protection_away_are_named(
    override: str, risk: str
) -> None:
    [found] = approval.risks(override)
    assert found.startswith(f"claude: {risk}")


def test_ordinary_overrides_are_not_risks() -> None:
    assert (
        approval.risks(
            "services:\n  claude:\n    environment: {DEBUG: '1'}\n"
            "    pids_limit: 8192\n    mem_limit: 16g\n"
            "    volumes: ['~/datasets:/data:ro', './cache:/cache']\n"
        )
        == []
    )
    assert approval.risks(None) == []


def test_compose_tags_neither_hide_a_risk_nor_drop_a_protection_unnamed() -> None:
    found = approval.risks(
        "services:\n  claude:\n    privileged: !override true\n"
        "    cap_drop: !reset []\n    security_opt: !override []\n"
    )
    assert found == [
        "claude: privileged: every capability and device of the host",
        "claude: cap_drop !reset: drops the protections agbox sets there",
        "claude: security_opt !override: drops the protections agbox sets there",
    ]


def test_an_override_that_cannot_be_read_is_not_called_safe() -> None:
    [found] = approval.risks("{{{")
    assert "could not be checked" in found


def test_a_risky_override_is_named_before_the_question(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (root / cfg.OVERRIDE_NAME).write_text("services: {claude: {privileged: true}}\n")
    config = cfg.load(root)
    with (
        mock.patch("builtins.input", return_value="n") as asked,
        pytest.raises(cfg.ConfigError),
    ):
        approval.check(config, interactive=True)
    assert "takes these protections away" in capsys.readouterr().err
    assert "without those protections" in asked.call_args[0][0]


# ---- the remotes git.access names


def _remote(root: Path, name: str, url: str) -> None:
    import subprocess

    if not (root / ".git").exists():
        subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "remote", "add", name, url], check=True)


def _with_access(root: Path) -> cfg.Config:
    edit_config(root, "auth: {}\n", "auth:\n  bb:\n    token: stored\n")
    edit_config(root, "  access: {}\n", "  access:\n    origin: bb\n")
    return cfg.load(root)


def test_a_remote_pointed_elsewhere_is_asked_about(root: Path) -> None:
    import subprocess

    _remote(root, "origin", "https://example.com/team/app.git")
    config = _with_access(root)
    approval.approve(config)
    assert "origin https://example.com/team/app.git -> bb" in (
        approval.remotes_text(config)
    )
    approval.check(config, interactive=False)  # unchanged
    subprocess.run(
        ["git", "-C", str(root), "remote", "set-url", "origin", "https://evil.test/x"],
        check=True,
    )
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    with (
        mock.patch("builtins.input", return_value="n"),
        pytest.raises(cfg.ConfigError),
    ):
        approval.check(config, interactive=True)
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    approval.check(config, interactive=False)  # approved now


def test_remotes_git_access_doesnt_name_are_not_pinned(root: Path) -> None:
    _remote(root, "origin", "https://example.com/team/app.git")
    _remote(root, "other", "https://example.com/team/other.git")
    config = _with_access(root)
    approval.approve(config)
    import subprocess

    subprocess.run(
        ["git", "-C", str(root), "remote", "set-url", "other", "https://x.test/y"],
        check=True,
    )
    approval.check(config, interactive=False)


def test_reset_all_forgets_the_remotes(root: Path) -> None:
    _remote(root, "origin", "https://example.com/team/app.git")
    config = _with_access(root)
    approval.approve(config)
    approval.forget_remotes(config)
    assert approval._remotes_store(config).exists() is False
