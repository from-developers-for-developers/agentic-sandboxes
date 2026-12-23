# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox init` in a terminal, driven by scripted answers in a real git repo."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import generate, gitrepos, wizard
from agentic_sandboxes.docker import Check
from tests.helpers import SAIL_COMPOSE, ScriptedUI, touch

ALL_STEPS = [
    "Git identity",
    "Agents",
    "Base image",
    "Services",
    "Internet",
    "Hidden files",
    "Agent rules",
    ".gitignore",
]


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """A Laravel Sail app in a git repository, with secrets lying around."""
    root = (tmp_path / "app").resolve()
    touch(root, "docker-compose.yml", SAIL_COMPOSE)
    touch(root, ".env", "X=1")
    touch(root, "config/gcp.json", '{"type": "service_account", "private_key": "-"}')
    touch(root, ".claude/settings.json", "{}")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root


def test_the_proposals_take_one_answer(root: Path) -> None:
    ui = ScriptedUI(None)  # use these
    answers = wizard.run(root, ui)
    assert answers is not None
    assert ui.steps == []  # nothing asked one by one
    assert any(line.startswith("base       service:app") for line in ui.summary)
    assert answers.outbound == "strict"
    assert answers.agents == ["claude"]
    assert answers.image == "service:app"
    assert answers.services == ["mysql"]
    assert ".env" in answers.hidden
    assert answers.gitignore
    assert answers.git == []  # no remotes, no git step


def test_defaults_all_the_way(root: Path) -> None:
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 13)
    answers = wizard.run(root, ui)
    assert answers is not None
    assert ui.steps == ALL_STEPS
    assert answers.outbound == "strict"
    assert answers.agents == ["claude"]
    assert answers.image == "service:app"
    assert answers.services == ["mysql"]
    assert ".env" in answers.hidden
    assert "config/gcp.json" in answers.hidden
    assert answers.git_identity == {}
    assert answers.gitignore


def test_custom_choices_end_up_in_agbox_yaml(root: Path) -> None:
    ui = ScriptedUI(
        wizard.GO_THROUGH,
        lambda options: len(options) - 1,  # git: custom
        "Claude (sandbox)",
        "bot@example.com",  # name, email
        None,  # agents
        lambda options: len(options) - 2,  # base: custom
        "python:3.12-slim",
        wizard.NO_SERVICES,
        1,  # internet: open
        None,  # hidden: as proposed
        "storage/app/private/, *.p8",  # more patterns
        False,  # agent rules: no
        True,  # .gitignore
        True,  # write
    )
    answers = wizard.run(root, ui)
    assert answers is not None
    wizard.write(root, answers)
    config = cfg.load(root)
    assert config.image == "python:3.12-slim"
    assert config.services == []
    assert config.outbound == "open"
    assert config.git_identity == {
        "name": "Claude (sandbox)",
        "email": "bot@example.com",
    }
    assert "storage/app/private/" in config.hidden
    assert "*.p8" in config.hidden
    assert generate.commit_identity(config)["GIT_AUTHOR_NAME"] == "Claude (sandbox)"
    ignored = subprocess.run(
        ["git", "-C", str(root), "check-ignore", "-q", cfg.OVERRIDE_NAME],
        check=False,
    )
    assert ignored.returncode == 0


def test_declining_writes_nothing(root: Path) -> None:
    assert wizard.run(root, ScriptedUI(wizard.CANCEL)) is None
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 10, False)
    assert wizard.run(root, ui) is None
    assert not (root / cfg.CONFIG_NAME).exists()


def test_without_compose_or_git_fewer_steps(tmp_path: Path) -> None:
    with mock.patch("shutil.which", return_value=None):
        ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 8)
        answers = wizard.run(tmp_path, ui)
    assert answers is not None
    assert ui.steps == [
        "Agents",
        "Base image",
        "Internet",
        "Hidden files",
        "Agent rules",
    ]
    assert answers.image is None


def test_docker_checks_come_first(root: Path) -> None:
    ui = ScriptedUI(None)
    shown: list[str] = []
    ui.note = shown.append  # type: ignore[method-assign]
    wizard.run(root, ui, checks=[Check(False, "Docker is not running: start it")])
    assert shown[0] == "⚠ Docker is not running: start it"


def test_no_login_is_asked(root: Path) -> None:
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 13)
    wizard.run(root, ui)
    assert "Login" not in ui.steps
    assert not any(line.startswith("login") for line in ui.summary)


def test_a_remote_can_go_without_a_token(root: Path) -> None:
    subprocess.run(
        ["git", "-C", str(root), "remote", "add", "origin", "git@github.com:me/app"],
        check=True,
    )
    seen: list[str] = []

    def pick(options: list[str]) -> int:
        seen.extend(options)
        return wizard.NOTHING

    with mock.patch.object(
        gitrepos, "resolve_ssh", lambda host, user, port: "github.com"
    ):
        # identity, agents, base, services (how, which), internet;
        # git: change one, origin, nothing, then use these
        ui = ScriptedUI(
            wizard.GO_THROUGH,
            *[None] * 6,
            wizard.CHANGE_ONE,
            None,
            pick,
            wizard.USE_GIT,
            *[None] * 5,
        )
        answers = wizard.run(root, ui)
    assert answers is not None
    assert seen == ["Token  kept on this machine; asked for after this", "Nothing"]
    assert answers.git == []


def test_the_rules_are_proposed_and_pointed_to(root: Path) -> None:
    ui = ScriptedUI(None)
    answers = wizard.run(root, ui)
    assert answers is not None
    assert answers.rules == ["CLAUDE.md"]  # Claude chosen, no instruction file yet
    assert "rules      AGBOX-RULES.md, from CLAUDE.md" in ui.summary
    wizard.write(root, answers)
    assert (root / "AGBOX-RULES.md").read_text().startswith("# Rules for coding agents")
    assert (root / "CLAUDE.md").read_text() == "@AGBOX-RULES.md\n"


def test_every_remote_gets_a_token_ssh_ones_too(root: Path) -> None:
    for name, url in (
        ("origin", "git@github.com:me/app.git"),
        ("work", "https://git.example.com/team/app.git"),
        ("alias", "git@work-git:team/other.git"),
    ):
        subprocess.run(["git", "-C", str(root), "remote", "add", name, url], check=True)
    with mock.patch.object(
        gitrepos,
        "resolve_ssh",
        lambda host, user, port: "git.example.com" if host == "work-git" else host,
    ):
        ui = ScriptedUI(None)
        answers = wizard.run(root, ui)
        shown = [f"{r.name}  {r.shown}" for r in wizard._remote_repos(root)]
    assert "alias  git.example.com/team/other" in shown
    assert answers is not None
    # Over HTTPS in the sandbox, an SSH remote too: a token each.
    shown = {c.remote.name: c.shown for c in answers.git}
    assert shown == {
        "origin": "token, kept on this machine (auth `github`)",
        "work": "token, kept on this machine (auth `git`)",
        "alias": "token, kept on this machine (auth `git`)",
    }
    assert "git        origin → token, kept on this machine (auth `github`)" in (
        ui.summary
    )
    assert not any("SSH key" in line for line in ui.summary)


def test_an_ssh_remote_with_a_port_is_offered_no_token(root: Path) -> None:
    url = "ssh://git@git.example.com:7999/proj/app.git"
    subprocess.run(["git", "-C", str(root), "remote", "add", "bb", url], check=True)
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 6, wizard.CHANGE_ONE, 0, *[None] * 6)
    answers = wizard.run(root, ui)
    assert answers is not None
    assert answers.git == []
    said = [line for line in ui.lines if "SSH address with a port" in line]
    # Said when the step starts, and again when you try to change it.
    assert len(said) == 2
    assert "git remote set-url bb https://HOST/PATH.git" in said[0]


def test_no_git_access_is_one_answer(root: Path) -> None:
    subprocess.run(
        ["git", "-C", str(root), "remote", "add", "o", "https://example.com/a/b"],
        check=True,
    )
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 6, wizard.NO_GIT, *[None] * 5)
    answers = wizard.run(root, ui)
    assert answers is not None
    assert "Git remotes" in ui.steps
    assert answers.git == []


def test_no_workspace_is_asked(root: Path) -> None:
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 20)
    wizard.run(root, ui)
    assert "Workspace" not in ui.steps


def test_a_rerun_keeps_copy(root: Path) -> None:
    ui = ScriptedUI(wizard.USE_THESE)
    answers = wizard.run(root, ui)
    assert answers is not None
    answers.kept["copy"] = ["conf/local.yml"]
    wizard.write(root, answers)
    current = wizard.current(cfg.load(root))
    wizard.write(root, current)
    assert cfg.load(root).copy == ["conf/local.yml"]
