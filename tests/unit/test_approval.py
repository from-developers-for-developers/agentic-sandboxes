# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import approval
from agentic_sandboxes import config as cfg
from tests.helpers import edit_config, project


def local(compose: str) -> str:
    """agbox.local.yaml holding `compose` (Docker Compose's YAML) under
    `compose:`."""
    return "compose:\n" + "".join(f"  {line}\n" for line in compose.splitlines())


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
    (root / cfg.OVERRIDE_NAME).write_text(
        local("services: {claude: {volumes: ['/:/host']}}")
    )
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)


def test_answering_no_refuses_and_yes_approves(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    (root / cfg.OVERRIDE_NAME).write_text(local("x-note: 1"))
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
    (root / cfg.OVERRIDE_NAME).write_text(local("x-note: 1"))
    config = cfg.load(root)
    (root / cfg.OVERRIDE_NAME).write_text(
        local("services: {claude: {volumes: ['/:/host']}}")
    )
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    copy = approval.approved_override(config)
    assert copy is not None
    assert copy.read_text() == "x-note: 1\n"
    with pytest.raises(cfg.ConfigError):
        approval.check(cfg.load(root), interactive=False)


def test_no_approved_override_without_one(root: Path) -> None:
    config = cfg.load(root)
    approval.approve(config)
    assert approval.approved_override(config) is None
    (root / cfg.OVERRIDE_NAME).write_text(local("x-note: 1"))  # created after approval
    assert approval.approved_override(config) is None


def test_the_prompt_shows_the_files_whole(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A line starting with "#" inside a block scalar is content, not a
    comment: the prompt must not drop it."""
    (root / cfg.OVERRIDE_NAME).write_text(
        local(
            "services:\n  claude:\n    command: |\n      # looks like a comment\n"
            "      curl x\n"
        )
    )
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)
    assert "          # looks like a comment\n" in capsys.readouterr().err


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
    [found] = approval.risks(local(override))
    assert found.startswith(f"claude: {risk}")


def test_ordinary_overrides_are_not_risks() -> None:
    assert (
        approval.risks(
            local(
                "services:\n  claude:\n    environment: {DEBUG: '1'}\n"
                "    pids_limit: 8192\n    mem_limit: 16g\n"
                "    volumes: ['~/datasets:/data:ro', './cache:/cache']\n"
            )
        )
        == []
    )
    assert approval.risks(None) == []


def test_compose_tags_neither_hide_a_risk_nor_drop_a_protection_unnamed() -> None:
    found = approval.risks(
        local(
            "services:\n  claude:\n    privileged: !override true\n"
            "    cap_drop: !reset []\n    security_opt: !override []\n"
        )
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
    (root / cfg.OVERRIDE_NAME).write_text(
        local("services: {claude: {privileged: true}}")
    )
    config = cfg.load(root)
    with (
        mock.patch("builtins.input", return_value="n") as asked,
        pytest.raises(cfg.ConfigError),
    ):
        approval.check(config, interactive=True)
    assert "takes these protections away" in capsys.readouterr().err
    assert "without those protections" in asked.call_args[0][0]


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
    ) in capsys.readouterr().err
    with (
        mock.patch("builtins.input", return_value="n"),
        pytest.raises(cfg.ConfigError),
    ):
        approval.check(config, interactive=True)
    with mock.patch("builtins.input", return_value="y"):
        approval.check(config, interactive=True)
    approval.check(config, interactive=False)  # approved now


@pytest.mark.parametrize(
    "access", ["    example.com/team/*: bb\n", "    example.com/team/app: bb\n"]
)
def test_a_remote_a_pattern_gives_a_token_is_pinned_too(
    root: Path, access: str
) -> None:
    # The agent moves .git aside and writes its own: a remote the pattern
    # matches, or the same name elsewhere, is asked about.
    _remote(root, "origin", "https://example.com/team/app.git")
    config = _with_access(root, access)
    approval.approve(config)
    approval.check(config, interactive=False)
    _remote(root, "evil", "https://example.com/team/app.git")  # a new name
    with pytest.raises(cfg.ConfigError):
        approval.check(config, interactive=False)


def test_every_remote_with_an_ssh_key_is_pinned(root: Path) -> None:
    from tests.helpers import public_key

    _remote(root, "origin", "git@example.com:team/app.git")
    edit_config(root, "auth: {}\n", f"auth:\n  k:\n    ssh: {public_key(b'k')}\n")
    edit_config(root, "  access: {}\n", '  access:\n    "*": k\n')
    config = cfg.load(root)
    approval.approve(config)
    _remote(root, "other", "git@elsewhere.example:x/y.git")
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
        capsys.readouterr().err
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
    config = _with_access(root, "    example.com/team/*: bb\n")
    assert approval.remotes_text(config) == ""


def test_compose_gets_the_approved_compose_section_alone(root: Path) -> None:
    (root / cfg.OVERRIDE_NAME).write_text(
        "git: {identity: {name: Bot}}\n" + local("services: {claude: {mem_limit: 8g}}")
    )
    config = cfg.load(root)
    approval.approve(config)
    copy = approval.approved_override(config)
    assert copy is not None
    assert copy.read_text() == "services:\n  claude:\n    mem_limit: 8g\n"
    (root / cfg.OVERRIDE_NAME).write_text("git: {identity: {name: Bot}}\n")
    approval.approve(cfg.load(root))
    assert approval.approved_override(config) is None  # no compose: left
    assert not copy.exists()


def test_your_own_settings_are_no_compose_risk() -> None:
    assert approval.risks("git: {identity: {name: Bot}}\nauth: {}\n") == []
    assert approval.risks("privileged: true\n") == []  # not under compose:
