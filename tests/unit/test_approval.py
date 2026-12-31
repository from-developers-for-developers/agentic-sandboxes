# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import approval
from agentic_sandboxes import config as cfg
from tests.helpers import edit_config, project


def local(value: str) -> str:
    """agbox.local.yaml giving the agent APP_NOTE=`value`."""
    return f"agent:\n  env:\n    APP_NOTE: {value!r}\n"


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
    edit_config(root, "    - .env\n", "")
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    approval.approve(config)
    approval.check(config, interactive=False)


def test_a_new_override_file_needs_approval(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    (root / cfg.OVERRIDE_NAME).write_text(local("1"))
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)


def test_answering_no_refuses_and_yes_approves(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    (root / cfg.OVERRIDE_NAME).write_text(local("1"))
    config = cfg.load(root)
    with (
        mock.patch("builtins.input", return_value="n"),
        pytest.raises(cfg.ConfigError),
    ):
        approval.check(config, interactive=True)
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    approval.check(config, interactive=False)


def test_each_place_that_changed_is_asked_about(root: Path) -> None:
    approval.approve(cfg.load(root))
    text = (root / cfg.CONFIG_NAME).read_text()
    (root / cfg.CONFIG_NAME).write_text(f"# first\n{text}# last\n")
    config = cfg.load(root)
    with (
        mock.patch("builtins.input", side_effect=["y", "n"]),
        pytest.raises(cfg.ConfigError, match="not approved"),
    ):
        approval.check(config, interactive=True)
    assert not approval.is_approved(config)
    with mock.patch("builtins.input", side_effect=["y", "y"]):
        approval.check(config, interactive=True)
    assert approval.is_approved(config)


def test_what_is_approved_is_what_was_loaded_not_a_later_change(root: Path) -> None:
    """An agent changing the files after they were read cannot get its change
    approved or used: approval uses the text agbox loaded."""
    (root / cfg.OVERRIDE_NAME).write_text(local("1"))
    config = cfg.load(root)
    (root / cfg.OVERRIDE_NAME).write_text(local("2"))
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    assert approval.approved_text(config, cfg.OVERRIDE_NAME) == local("1")
    assert config.environment["APP_NOTE"] == "1"
    with pytest.raises(cfg.ConfigError):
        approval.check(cfg.load(root), interactive=False)


def test_the_prompt_shows_the_files_whole(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A line starting with "#" inside a block scalar is content, not a
    comment: the prompt must not drop it."""
    (root / cfg.OVERRIDE_NAME).write_text(
        "agent:\n  env:\n    APP_NOTE: |\n      # looks like a comment\n      x\n"
    )
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    assert "        # looks like a comment\n" in capsys.readouterr().err


def test_shown_makes_control_characters_visible() -> None:
    assert approval.shown("a\tb\x1b[2K\x07​c") == "a\tb\\x1b[2K\\x07\\u200bc"


def test_end_of_input_at_the_prompt_means_no(root: Path) -> None:
    config = cfg.load(root)
    with (
        mock.patch("builtins.input", side_effect=EOFError),
        pytest.raises(cfg.ConfigError, match="not approved"),
    ):
        approval.check(config, interactive=True)


# ---- the remotes git.access gives a credential


def _remote(root: Path, name: str, url: str) -> None:
    import subprocess

    if not (root / ".git").exists():
        subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "remote", "add", name, url], check=True)


def _set_url(root: Path, name: str, url: str) -> None:
    import subprocess

    subprocess.run(["git", "-C", str(root), "remote", "set-url", name, url], check=True)


def _with_access(root: Path, access: str = "    origin: bb\n") -> cfg.Config:
    edit_config(root, "auth: {}\n", "auth:\n  bb:\n    token: stored\n")
    edit_config(root, "  access: {}\n", "  access:\n" + access)
    return cfg.load(root)


def test_a_remote_pointed_elsewhere_is_asked_about(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _remote(root, "origin", "https://example.com/team/app.git")
    config = _with_access(root)
    approval.approve(config)
    assert approval.remotes_text(config) == (
        "origin\thttps://example.com/team/app.git\tbb\texample.com/team/app\n"
    )
    approval.check(config, interactive=False)  # unchanged
    _set_url(root, "origin", "https://evil.test/x.git")
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    assert (
        "remote origin: example.com/team/app (https://example.com/team/app.git) → "
        "https://evil.test/x.git, gets bb"
    ) in capsys.readouterr().err.replace("\n    ↪ ", "")
    with (
        mock.patch("builtins.input", return_value="n"),
        pytest.raises(cfg.ConfigError),
    ):
        approval.check(config, interactive=True)
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    approval.check(config, interactive=False)  # approved now


def test_a_remote_git_access_does_not_name_gets_nothing_and_no_pin(
    root: Path,
) -> None:
    # The same URL under another name: no credential goes to it, so nothing
    # needs asking.
    _remote(root, "origin", "https://example.com/team/app.git")
    config = _with_access(root)
    approval.approve(config)
    _remote(root, "evil", "https://example.com/team/app.git")
    assert "evil" not in approval.remotes_text(config)
    approval.check(config, interactive=False)


def test_an_ssh_remote_with_a_token_is_pinned(root: Path) -> None:
    _remote(root, "origin", "git@example.com:team/app.git")
    edit_config(root, "auth: {}\n", "auth:\n  k:\n    token: stored\n")
    edit_config(root, "  access: {}\n", "  access:\n    origin: k\n")
    config = cfg.load(root)
    approval.approve(config)
    _set_url(root, "origin", "git@elsewhere.example:x/y.git")
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)


def test_without_pins_remotes_with_a_credential_are_asked_about(root: Path) -> None:
    _remote(root, "origin", "https://example.com/team/app.git")
    config = _with_access(root)
    approval.approve(config, pins=False)  # settings approved, no pins yet
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)


def test_an_unrelated_settings_change_shows_the_remote_change(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _remote(root, "origin", "https://example.com/team/app.git")
    config = _with_access(root)
    approval.approve(config)
    _set_url(root, "origin", "https://evil.test/x.git")
    edit_config(root, "outbound: strict\n", "outbound: open\n")
    with mock.patch("builtins.input", return_value="y"):
        approval.check(cfg.load(root), interactive=True)
    assert "(https://example.com/team/app.git) → https://evil.test/x.git" in (
        capsys.readouterr().err.replace("\n    ↪ ", "")
    )


def test_remotes_without_a_credential_are_not_pinned(root: Path) -> None:
    _remote(root, "origin", "https://example.com/team/app.git")
    _remote(root, "other", "https://example.com/team/other.git")
    config = _with_access(root)
    approval.approve(config)
    _set_url(root, "other", "https://x.test/y")
    approval.check(config, interactive=False)


def test_a_global_credential_going_to_a_new_host_is_said(root: Path) -> None:
    import dataclasses

    _remote(root, "origin", "https://example.com/team/app.git")
    config = _with_access(root)
    config.auth["bb"] = dataclasses.replace(config.auth["bb"], scope=cfg.GLOBAL_SCOPE)
    changes = approval.pin_changes(config, approval.remotes_text(config))
    assert changes[0] == (
        "remote origin: example.com/team/app (https://example.com/team/app.git) "
        "gets bb (new)"
    )
    assert "from your global settings" in changes[1]
    assert "example.com for the first time" in changes[1]


def test_reset_all_forgets_the_remotes(root: Path) -> None:
    _remote(root, "origin", "https://example.com/team/app.git")
    config = _with_access(root)
    approval.approve(config)
    approval.forget_remotes(config)
    assert approval._pins_store(config).exists() is False


def test_init_keeping_the_settings_approves_and_pins_nothing(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes.cli import initialization

    _remote(root, "origin", "https://example.com/team/app.git")
    config = _with_access(root)
    approval.approve(config)
    # The agent points origin elsewhere and changes agbox.yaml; you run
    # `agbox init claude` (it keeps agbox.yaml): neither is approved by it.
    _set_url(root, "origin", "https://evil.example/team/x.git")
    edit_config(root, "\n  access:", "\n# by the agent\n  access:")
    assert initialization.init(root, "claude") == 0
    config = cfg.load(root)
    assert approval.pin_changes(config, approval.remotes_text(config))
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    err = capsys.readouterr().err
    assert "# by the agent" in err
    assert "evil.example/team/x (https://evil.example/team/x.git)" in err


def test_a_pin_shows_where_the_url_goes(root: Path) -> None:
    _remote(root, "origin", "https://example.com/team/app.git")
    config = _with_access(root)
    approval.approve(config)
    _set_url(root, "origin", "https://example.com@evil.example/team/app.git")
    [change] = approval.pin_changes(config, approval.remotes_text(config))
    assert "→ evil.example/team/app (https://example.com@evil.example/" in change


def test_a_remote_with_a_secret_in_its_url_is_never_pinned(root: Path) -> None:
    _remote(root, "origin", "https://me:hunter2@example.com/team/app.git")
    config = _with_access(root)
    assert approval.remotes_text(config) == ""
