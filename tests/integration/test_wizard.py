# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox init` in a terminal, driven by scripted answers in a real git repo."""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import generate, gitrepos, sshkeys, wizard
from agentic_sandboxes.docker import Check
from tests.helpers import SAIL_COMPOSE, ScriptedUI, public_key, touch

ALL_STEPS = [
    "Git identity",
    "Agents",
    "Login",
    "Base image",
    "Services",
    "Internet",
    "Workspace",
    "Hidden files",
    "Agent rules",
    ".gitignore",
]
KEY = sshkeys.parse_lines(public_key(b"k", "work@laptop"))[0]


@pytest.fixture(autouse=True)
def no_agent_cli() -> Iterator[None]:
    """The agent's CLI is not on this machine, unless a test says so."""
    with mock.patch.object(wizard, "_can_make_token", return_value=False):
        yield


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
    assert answers.agent_login == "sandbox"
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
    assert answers.network is None
    assert ".env" in answers.hidden
    assert "config/gcp.json" in answers.hidden
    assert answers.git_identity == {}
    assert answers.gitignore
    assert answers.workspace == "shared"


def test_custom_choices_end_up_in_agbox_yaml(root: Path) -> None:
    ui = ScriptedUI(
        wizard.GO_THROUGH,
        lambda options: len(options) - 1,  # git: custom
        "Claude (sandbox)",
        "bot@example.com",  # name, email
        None,  # agents
        wizard.LOGIN_HOST,
        lambda options: len(options) - 2,  # base: custom
        "python:3.12-slim",
        wizard.WHOLE_NETWORK,
        1,  # internet: open
        wizard.WORKSPACE_ISOLATED_CHOICE,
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
    assert config.login_on_host
    assert config.image == "python:3.12-slim"
    assert config.network == "sail"
    assert config.services == []
    assert config.outbound == "open"
    assert config.workspace == "isolated"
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
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 12, False)
    assert wizard.run(root, ui) is None
    assert not (root / cfg.CONFIG_NAME).exists()


def test_without_compose_or_git_fewer_steps(tmp_path: Path) -> None:
    with mock.patch("shutil.which", return_value=None):
        ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 8)
        answers = wizard.run(tmp_path, ui)
    assert answers is not None
    assert ui.steps == [
        "Agents",
        "Login",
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


def test_keeping_the_login_here_is_proposed_when_the_cli_is_here(root: Path) -> None:
    with mock.patch.object(wizard, "_can_make_token", return_value=True):
        ui = ScriptedUI(None)
        answers = wizard.run(root, ui)
    assert answers is not None
    assert answers.agent_login == "host"
    assert "login      on this machine; the agent can't take it" in ui.summary


def test_ssh_offers_new_keys_agent_keys_and_key_files(
    root: Path, tmp_path: Path
) -> None:
    usual = sshkeys.Agent(sshkeys.YOUR_AGENT, tmp_path / "agent.sock", True)
    onepassword = sshkeys.Agent(sshkeys.ONEPASSWORD, tmp_path / "op.sock", False)
    secretive = sshkeys.Agent("Secretive", tmp_path / "s.sock", False)
    held = sshkeys.parse_lines(public_key(b"d", "deploy"))[0]
    (tmp_path / "id_work").write_text("private", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(root), "remote", "add", "origin", "git@github.com:me/app"],
        check=True,
    )
    seen: list[str] = []

    def pick(options: list[str]) -> int:
        seen.extend(options)
        return next(i for i, o in enumerate(options) if o.startswith("~/.ssh/"))

    with (
        mock.patch.object(
            sshkeys, "agents", return_value=[usual, onepassword, secretive]
        ),
        mock.patch.object(
            sshkeys,
            "agent_keys",
            side_effect=lambda a: [held] if a is onepassword else [],
        ),
        mock.patch.object(
            sshkeys,
            "key_files",
            return_value=[(tmp_path / "id_work.pub", KEY), (tmp_path / "x.pub", held)],
        ),
        mock.patch.object(sshkeys, "onepassword_cli", return_value=True),
        mock.patch.object(
            gitrepos,
            "resolve_ssh",
            lambda host, user, port: gitrepos.Ssh("git", host, 22),
        ),
    ):
        notes: list[str] = []
        # identity, agents, login, base, services (how, which), internet;
        # git: change one, origin, an SSH key, which, then use these
        ui = ScriptedUI(
            wizard.GO_THROUGH,
            *[None] * 8,
            wizard.CHANGE_ONE,
            None,
            wizard.SSH_KEY,
            pick,
            wizard.USE_GIT,
            *[None] * 5,
        )
        ui.note = notes.append  # type: ignore[method-assign]
        answers = wizard.run(root, ui)
    assert answers is not None
    assert seen[:2] == [
        "New key for this project, made in 1Password",
        "New key for this project, ~/.ssh/agbox-app, added to your SSH agent",
    ]
    assert "deploy (ssh-ed25519)  in 1Password" in seen
    # A key file already held by an agent is offered once, from the agent.
    assert [o for o in seen if o.startswith("~/.ssh/")] == [
        "~/.ssh/id_work.pub  key file, added to your SSH agent"
    ]
    [origin] = answers.git
    assert origin.ssh == wizard.SshChoice(
        "~/.ssh/id_work.pub", usual, KEY, key_file=tmp_path / "id_work"
    )
    assert "git        origin → SSH key ~/.ssh/id_work.pub" in ui.summary
    assert any(n.startswith("Secretive: make a new key in the app") for n in notes)


def test_the_rules_are_proposed_and_pointed_to(root: Path) -> None:
    ui = ScriptedUI(None)
    answers = wizard.run(root, ui)
    assert answers is not None
    assert answers.rules == ["CLAUDE.md"]  # Claude chosen, no instruction file yet
    assert "rules      AGBOX-RULES.md, from CLAUDE.md" in ui.summary
    wizard.write(root, answers)
    assert (root / "AGBOX-RULES.md").read_text().startswith("# Rules for coding agents")
    assert (root / "CLAUDE.md").read_text() == "@AGBOX-RULES.md\n"


def test_remotes_get_a_token_or_a_new_key_never_yours(root: Path) -> None:
    for name, url in (
        ("origin", "git@github.com:me/app.git"),
        ("work", "https://git.example.com/team/app.git"),
        ("alias", "git@work-git:team/other.git"),
    ):
        subprocess.run(["git", "-C", str(root), "remote", "add", name, url], check=True)
    work_git = gitrepos.Ssh("git", "git.example.com", 22)
    github = gitrepos.Ssh("git", "github.com", 22, identity_files=("~/.ssh/id_k",))
    agent = sshkeys.Agent(sshkeys.YOUR_AGENT, root / "agent.sock", True)
    with (
        mock.patch.object(
            gitrepos,
            "resolve_ssh",
            lambda host, user, port: work_git if host == "work-git" else github,
        ),
        mock.patch.object(sshkeys, "agents", return_value=[agent]),
        mock.patch.object(sshkeys, "agent_keys", return_value=[KEY]),
        mock.patch.object(
            sshkeys,
            "key_files_at",
            side_effect=lambda path: [KEY] if path.name == "id_k.pub" else [],
        ),
    ):
        ui = ScriptedUI(None)
        answers = wizard.run(root, ui)
        shown = [f"{r.name}  {r.shown}" for r in wizard._remote_repos(root)]
    assert "alias  git.example.com/team/other" in shown
    assert answers is not None
    # HTTPS: a token; SSH: a new key for that remote alone, never the key
    # your ssh uses there (it may open every repository of yours).
    new_key = "SSH key: a new one, ~/.ssh/agbox-app-{}; add its public key on the host"
    shown = {c.remote.name: c.shown for c in answers.git}
    assert shown["work"] == "token, kept on this machine (auth `git`)"
    for name in ("origin", "alias"):
        assert shown[name].startswith(new_key.format(name))
    assert all(c.ssh is None or c.ssh.key is None for c in answers.git)
    assert "git        work → token, kept on this machine (auth `git`)" in ui.summary


def test_no_git_access_is_one_answer(root: Path) -> None:
    subprocess.run(
        ["git", "-C", str(root), "remote", "add", "o", "https://example.com/a/b"],
        check=True,
    )
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 8, wizard.NO_GIT, *[None] * 5)
    answers = wizard.run(root, ui)
    assert answers is not None
    assert "Git remotes" in ui.steps
    assert answers.git == []


def test_a_hidden_name_with_too_many_spellings_is_refused_before_writing(
    root: Path,
) -> None:
    long_name = "a-very-long-secret-file-name.key"
    touch(root, long_name, "x")
    ui = ScriptedUI(
        None,  # proposed patterns, *.key among them: this file can't be hidden
        None,  # no more patterns
        "secrets/",  # asked again: a folder instead
    )
    refused: list[str] = []
    ui.write = refused.append  # type: ignore[method-assign]
    answers = wizard.Answers(agents=["claude"])
    context = wizard.Context(root, None, None, False)
    with mock.patch.object(wizard.spellings, "case_insensitive", return_value=True):
        wizard._hidden(ui, 1, 1, answers, context)
    assert answers.hidden == ["secrets/"]
    assert any(long_name in text and "can't be hidden" in text for text in refused)
    assert not any(text.startswith("not started") for text in refused)


def test_the_workspace_is_asked_only_at_a_repositorys_top(root: Path) -> None:
    sub = root / "sub"
    sub.mkdir()
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 20)
    wizard.run(sub, ui)
    assert "Workspace" not in ui.steps


def test_a_rerun_keeps_the_workspace_and_copy(root: Path) -> None:
    ui = ScriptedUI(wizard.USE_THESE)
    answers = wizard.run(root, ui)
    assert answers is not None
    answers.workspace = "isolated"
    answers.kept["copy"] = ["conf/local.yml"]
    wizard.write(root, answers)
    current = wizard.current(cfg.load(root))
    assert current.workspace == "isolated"
    assert "workspace  isolated: a clone of its own; only commits come out" in (
        current.summary(True)
    )
    wizard.write(root, current)
    config = cfg.load(root)
    assert (config.workspace, config.copy) == ("isolated", ["conf/local.yml"])
