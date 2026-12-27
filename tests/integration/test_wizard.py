# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox init` in a terminal, driven by scripted answers in a real git repo."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import generate, gitrepos, wizard
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.docker import Check
from tests.helpers import SAIL_COMPOSE, ScriptedUI, commit, touch

ALL_STEPS = [
    "Git identity",
    "Agents",
    "Model",
    "Permissions",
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
    ui = ScriptedUI(None, None)  # use these; permissions: no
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
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 15)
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
        None,  # model
        None,  # permissions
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
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 12, False)
    assert wizard.run(root, ui) is None
    assert not (root / cfg.CONFIG_NAME).exists()


def test_without_compose_or_git_fewer_steps(tmp_path: Path) -> None:
    with mock.patch("shutil.which", return_value=None):
        ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 10)
        answers = wizard.run(tmp_path, ui)
    assert answers is not None
    assert ui.steps == [
        "Agents",
        "Model",
        "Permissions",
        "Base image",
        "Internet",
        "Hidden files",
        "Agent rules",
    ]
    assert answers.image is None


def test_docker_checks_come_first(root: Path) -> None:
    ui = ScriptedUI(None, None)
    shown: list[str] = []
    ui.note = shown.append  # type: ignore[method-assign]
    wizard.run(root, ui, checks=[Check(False, "Docker is not running: start it")])
    assert shown[0] == "⚠ Docker is not running: start it"


def test_no_login_is_asked(root: Path) -> None:
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 15)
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
        # identity, agents, model, permissions, base, services (how, which), internet;
        # git: change one, origin, nothing, then use these
        ui = ScriptedUI(
            wizard.GO_THROUGH,
            *[None] * 8,
            wizard.CHANGE_ONE,
            None,
            pick,
            wizard.USE_GIT,
            *[None] * 5,
        )
        answers = wizard.run(root, ui)
    assert answers is not None
    assert seen == ["Token  asked for after this", "Nothing"]
    assert answers.git == []


def test_the_rules_are_proposed_and_pointed_to(root: Path) -> None:
    ui = ScriptedUI(None, None)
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
        ui = ScriptedUI(None, None)
        answers = wizard.run(root, ui)
        shown = [f"{r.name}  {r.shown}" for r in wizard._remote_repos(root)]
    assert "alias  git.example.com/team/other" in shown
    assert answers is not None
    # Over HTTPS in the sandbox, an SSH remote too: a token each.
    shown = {c.remote.name: c.shown for c in answers.git}
    assert shown == {
        "origin": "token (auth `github`)",
        "work": "token (auth `git`)",
        "alias": "token (auth `git`)",
    }
    assert "git        origin → token (auth `github`)" in (ui.summary)
    assert not any("SSH key" in line for line in ui.summary)


def test_an_ssh_remote_with_a_port_is_offered_no_token(root: Path) -> None:
    url = "ssh://git@git.example.com:7999/proj/app.git"
    subprocess.run(["git", "-C", str(root), "remote", "add", "bb", url], check=True)
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 8, wizard.CHANGE_ONE, 0, *[None] * 6)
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
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 8, wizard.NO_GIT, *[None] * 5)
    answers = wizard.run(root, ui)
    assert answers is not None
    assert "Git remotes" in ui.steps
    assert answers.git == []


def test_no_workspace_is_asked(root: Path) -> None:
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 20)
    wizard.run(root, ui)
    assert "Workspace" not in ui.steps


def test_a_rerun_keeps_copy(root: Path) -> None:
    ui = ScriptedUI(wizard.USE_THESE, None)
    answers = wizard.run(root, ui)
    assert answers is not None
    answers.kept["copy"] = ["conf/local.yml"]
    wizard.write(root, answers)
    current = wizard.current(cfg.load(root))
    wizard.write(root, current)
    assert cfg.load(root).copy == ["conf/local.yml"]


# ---- the model and permissions


def claude(answers: wizard.Answers | None) -> dict[str, object]:
    assert answers is not None
    return wizard.agent_settings(answers, "claude")


def test_the_model_is_yours_or_opus(root: Path) -> None:
    answers = wizard.run(root, ScriptedUI(None, None))
    assert claude(answers) == {"model": "opus"}
    settings = touch(Path.home(), ".claude/settings.json", '{"model": "sonnet[1m]"}')
    ui = ScriptedUI(None, None)
    assert claude(wizard.run(root, ui)) == {"model": "sonnet[1m]"}
    assert "model      sonnet[1m]" in ui.summary
    # Another provider's name, or no model at all: opus.
    for text in ('{"model": "arn:aws:bedrock:x"}', "[]", "not json"):
        settings.write_text(text)
        assert claude(wizard.run(root, ScriptedUI(None, None))) == {"model": "opus"}


def test_all_permissions_are_asked_for_and_never_the_default(root: Path) -> None:
    ui = ScriptedUI(wizard.USE_THESE, True)
    answers = wizard.run(root, ui)
    assert ui.asked[-1] == (
        "confirm",
        "Allow Claude Code everything, without asking you?",
    )
    assert claude(answers) == {
        "model": "opus",
        "permissions": {"defaultMode": "bypassPermissions"},
    }
    assert answers is not None
    wizard.write(root, answers)
    config = cfg.load(root)
    managed = generate.agent_settings(config, AGENTS["claude"])
    assert managed["permissions"]["defaultMode"] == "bypassPermissions"


def test_a_rerun_takes_permissions_back_and_keeps_the_rest(root: Path) -> None:
    own = {"deny": ["Bash(git push:*)"], "defaultMode": "bypassPermissions"}
    before = {"claude": {"model": "sonnet", "permissions": own}}
    cfg.create(root, "claude", agent_settings=before)
    current = wizard.current(cfg.load(root))

    def pick(options: tuple[list[str], list[bool]]) -> list[int]:
        labels = options[0]
        return [i for i, o in enumerate(labels) if o.startswith(("Model", "Perm"))]

    # The model set now is proposed; permissions: no; own settings not moved.
    ui = ScriptedUI(pick, None, False, None, None)
    answers = wizard.run(root, ui, current=current)
    assert claude(answers) == {
        "model": "sonnet",
        "permissions": {"deny": ["Bash(git push:*)"]},
    }


# ---- hidden files: what git brings in is asked about, the rest is not


def candidates(ui: ScriptedUI) -> list[str]:
    """The patterns the hidden files step asked about."""
    asked = [p for kind, p in ui.asked if kind == "checkbox"]
    return [label.split("  ")[0] for label in asked[-1][0]]


def test_only_secrets_in_git_are_asked_about(root: Path) -> None:
    touch(root, ".gitignore", ".env.local\n.certs/\n")
    commit(root)
    touch(root, ".env.local", "X=1")
    touch(root, ".certs/server.pem")
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 15)
    answers = wizard.run(root, ui)
    assert answers is not None
    assert candidates(ui) == [".env", "config/gcp.json"]
    # Hidden all the same: committed later, or in your Dockerfile's build.
    assert set(answers.standing) == {
        ".env.local",
        "*.pem",
        "*.key",
        "id_rsa",
        "id_ed25519",
        "secrets/",
    }
    assert set(answers.standing) < set(answers.hidden)
    assert "hidden     .env, config/gcp.json" in ui.summary


def test_a_file_kept_visible_is_hidden_by_no_other_pattern(root: Path) -> None:
    commit(root)
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 8, [], *[None] * 5)
    answers = wizard.run(root, ui)
    assert answers is not None
    assert ".env" not in answers.hidden
    assert "config/gcp.json" not in answers.hidden
    assert "*.key" in answers.hidden


def test_with_no_secret_in_git_nothing_is_asked(tmp_path: Path) -> None:
    root = (tmp_path / "plain").resolve()
    root.mkdir()
    commit(root)
    answers = wizard.Answers(agents=["claude"])
    ui = ScriptedUI()  # any question fails
    wizard._hidden(ui, 1, 1, answers, wizard.Context(root, None, None, False))
    assert answers.hidden == answers.standing == cfg.DEFAULT_HIDDEN


def test_a_file_staged_or_deleted_since_the_commit_is_asked_about(root: Path) -> None:
    commit(root)
    (root / ".env").unlink()  # the commit still holds it
    touch(root, "certs/a.pem")
    subprocess.run(["git", "-C", str(root), "add", "certs"], check=True)
    ui = ScriptedUI(None, None)
    context = wizard.Context(root, None, None, False)
    wizard._hidden(ui, 1, 1, wizard.Answers(agents=["claude"]), context)
    assert candidates(ui) == [".env", "*.pem", "config/gcp.json"]
