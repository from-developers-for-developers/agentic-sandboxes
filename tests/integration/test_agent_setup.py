# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox init`'s choice to let the agent set the sandbox up: what you are told
first, the session it starts, and what its proposal may change."""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import (
    agentsetup,
    approval,
    credentials,
    docker,
    generate,
    outbound,
    proposal,
    review,
    tui,
    wizard,
)
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE, CODEX
from agentic_sandboxes.cli import initialization, main, proposals, sandbox
from agentic_sandboxes.errors import AgboxError
from agentic_sandboxes.providers.onepassword import OnePassword
from tests.helpers import ScriptedUI, commit, touch

GIT = "git_tokens: [{name: origin, why: you want pushes}]\n"
MINE = "env: [{name: MINE, value: '1', why: w, own: true}]\n"


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = (tmp_path / "home").resolve()
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    root = (tmp_path / "app").resolve()
    touch(root, "keys/prod.key")
    touch(root, ".env.testing", "A=1")
    touch(root, ".gitignore", ".env\nlocal/\n")
    touch(root, ".env", "REAL=1")
    commit(root)
    url = "https://github.com/me/app.git"
    subprocess.run(["git", "-C", str(root), "remote", "add", "origin", url], check=True)
    return root


def init(root: Path, *answers: object, agent: str = "claude") -> tuple[int, ScriptedUI]:
    ui = ScriptedUI(*answers)
    with (
        mock.patch.object(tui, "Terminal", return_value=ui),
        mock.patch.object(docker, "checks", return_value=[]),
        mock.patch.object(initialization, "offer_tokens"),
        mock.patch.object(initialization, "_offer_git_token"),
        mock.patch.object(OnePassword, "available", return_value=False),
    ):
        return initialization.init(root, agent, interactive=True), ui


@pytest.fixture
def left(root: Path) -> cfg.Config:
    """A folder whose settings were left to the agent."""
    assert init(root, wizard.BY_AGENT, True)[0] == initialization.AGENT_NEXT
    return cfg.load(root)


@pytest.fixture
def stored() -> Iterator[dict[str, str]]:
    """The tokens stored on this machine, in a terminal without 1Password."""
    found: dict[str, str] = {}
    with (
        mock.patch.object(credentials, "store", found.__setitem__),
        mock.patch.object(credentials, "load", found.get),
        mock.patch.object(OnePassword, "available", return_value=False),
        mock.patch.object(review.termios, "tcflush"),
        mock.patch.object(proposals.sys, "stdin") as stdin,
    ):
        stdin.isatty.return_value = True
        yield found


def session(
    config: cfg.Config,
    *texts: str | None,
    says: tuple[str, ...] = (),
    tokens: tuple[str, ...] = (),
    breaks: bool = False,
) -> list[list[str]]:
    """Run the agent: each of its sessions leaves the next proposal. Returns
    the commands it was started with. breaks: no start with a proposal's."""
    left_, commands = list(texts), []

    def prepare(now: cfg.Config, agent: object) -> Path:
        approval.check(now, interactive=False)
        if breaks and now.texts != config.texts:
            raise AgboxError("no")
        return Path("x")

    def compose(now: cfg.Config, file: Path, args: list[str]) -> int:
        commands.append(args[3:])
        text = left_.pop(0) if left_ else None
        if text is not None:
            touch(proposal.folder(now), proposal.FILE_NAME, text)
        return 0

    with (
        mock.patch.object(sandbox, "prepare", prepare),
        mock.patch.object(sandbox, "_compose", compose),
        mock.patch.object(sandbox, "_requests", return_value=None),
        mock.patch.object(sandbox, "drop_token"),
        mock.patch.object(sandbox.workspace_cli, "after_session"),
        mock.patch("builtins.input", side_effect=says),
        mock.patch("getpass.getpass", side_effect=tokens),
    ):
        sandbox.run(config, CLAUDE, CLAUDE.command, analyse=True, verify=True)
    return commands


# ---- the choice


def test_it_says_what_the_agent_reads_and_asks_first(root: Path) -> None:
    code, ui = init(root, wizard.BY_AGENT, True)
    assert code == initialization.AGENT_NEXT
    said = "\n".join(ui.lines)
    assert "every file git holds here" in said and "history" in said
    assert "uncommitted changes" in said and "api.anthropic.com" in said
    assert "not the files git ignores" in said
    assert "keys/prod.key" in said
    config = cfg.load(root)
    assert agentsetup.pending(config)
    # The safe defaults, approved, and no token but the agent's own.
    assert approval.is_approved(config)
    assert config.outbound == "strict" and "*.key" in config.hidden
    assert not agentsetup.gives(config)


def test_codex_can_set_it_up_too(root: Path) -> None:
    code, ui = init(root, wizard.BY_AGENT, True, agent="codex")
    assert code == initialization.AGENT_NEXT
    assert "goes to api.openai.com or chatgpt.com" in "\n".join(ui.lines)
    config = cfg.load(root)
    assert config.agents == ["codex"] and agentsetup.pending(config)
    # None of the project's own servers in that run (.codex/config.toml).
    found = generate.managed_files(agentsetup.bare(config, CODEX), CODEX)
    assert found is not None
    assert '"mcp_servers" = {}\n' in found[2]["requirements.toml"]


def test_what_was_proposed_before_the_choice_is_dropped(left: cfg.Config) -> None:
    touch(proposal.folder(left), proposal.FILE_NAME, MINE)
    agentsetup.begin(left)
    assert not proposal.pending(left)


def test_a_setup_session_has_no_mcp_server_of_the_project(left: cfg.Config) -> None:
    assert left.mcp_servers("claude") is None  # the agent finds its own
    given = []

    def prepare(now: cfg.Config, agent: object) -> Path:
        given.append(now.mcp_servers("claude"))
        return Path("x")

    with (
        mock.patch.object(sandbox, "prepare", prepare),
        mock.patch.object(sandbox, "_compose", return_value=0),
        mock.patch.object(sandbox, "_requests", return_value=None),
        mock.patch.object(sandbox, "drop_token"),
        mock.patch.object(sandbox.workspace_cli, "after_session"),
    ):
        for _ in range(2):  # the setup, then an ordinary start
            sandbox.run(left, CLAUDE, CLAUDE.command, analyse=True, verify=True)
    assert given == [{}, None]


@pytest.mark.parametrize(
    "extra", ["sandbox:\n  host_values: {T: id}\n", "security:\n  host_ports: [80]\n"]
)
def test_values_and_ports_of_this_machine_are_no_setup(root: Path, extra: str) -> None:
    config = cfg.load(root, text=f"agent:\n  use: [claude]\n{extra}")
    assert agentsetup.gives(config)


def test_a_no_goes_back_to_the_choices(root: Path) -> None:
    code, _ = init(root, wizard.BY_AGENT, False, wizard.CANCEL)
    assert code == 0
    assert not (root / cfg.CONFIG_NAME).exists()


def test_it_is_no_choice_for_global_settings(root: Path) -> None:
    ui = ScriptedUI(2)  # the last of three
    assert wizard.run(root, ui, global_=True) is None
    assert not any("agent set it up" in option for option in ui.asked[0][1])


def test_not_with_tokens_or_servers_kept_from_before(root: Path) -> None:
    ui = ScriptedUI(wizard.BY_AGENT, wizard.CANCEL)
    kept = {"claude": {"mine": {"command": "x"}}}
    assert wizard.run(root, ui, kept_mcp=kept) is None
    assert any("Take them out" in line for line in ui.lines)


@pytest.mark.parametrize("command", [["init"], []])
def test_the_agent_starts_right_after(root: Path, command: list[str]) -> None:
    ui = ScriptedUI(wizard.BY_AGENT, True)
    with (
        mock.patch.object(tui, "Terminal", return_value=ui),
        mock.patch.object(docker, "checks", return_value=[]),
        mock.patch.object(initialization, "offer_tokens"),
        mock.patch("sys.stdin.isatty", return_value=True),
        mock.patch("sys.stdout.isatty", return_value=True),
        mock.patch.object(sandbox, "run", return_value=0) as run,
    ):
        assert main(["-C", str(root), *command]) == 0
    run.assert_called_once()
    assert run.call_args.kwargs == {"analyse": True, "verify": True}


def test_another_choice_takes_it_back(root: Path, left: cfg.Config) -> None:
    init(root, 1, wizard.USE_THESE, None, None)  # start over
    assert not agentsetup.pending(cfg.load(root))


# ---- the session


def test_a_yes_applies_everything_and_the_agent_checks_it(
    left: cfg.Config, stored: dict[str, str]
) -> None:
    text = """
install: [{command: make deps, why: the build}]
hidden: [{name: config/prod.yml, why: a password}]
replace: [{name: .env, with: .env.testing, why: the tests}]
copy: [{name: local/fixtures/, why: the tests}]
env:
  - {name: APP_ENV, value: testing, why: phpunit}
  - {name: MINE, value: "1", why: yours, own: true}
mcp:
  - {name: docs, server: {command: docs-mcp}, why: the API}
  - name: tracker
    server: {type: http, url: "https://mcp.example.com/mcp"}
    token: true
    why: your tasks
git_tokens: [{name: origin, why: you want pushes}]
api_tokens: [{name: api.github.com, why: pull requests, methods: [GET, POST]}]
"""
    commands = session(left, text, says=("y",) * 11, tokens=("a", "b", "c"))
    config = cfg.load(left.root)
    assert config.install == ["make deps"]
    assert config.hidden == [*left.hidden, "config/prod.yml"]
    assert config.replace == {".env": ".env.testing"}
    assert config.copy == ["local/fixtures"]
    assert config.env == {"APP_ENV": "testing"}
    assert config.local_env == {"MINE": "1"}
    assert config.agent_mcp == {"claude": {"docs": {"command": "docs-mcp"}}}
    assert list(config.api("claude")) == ["mcp.example.com"]
    assert config.git_access == {"origin": "git-github_com"}
    assert config.tools["api.github.com"].methods == ("GET", "POST")
    assert outbound.reaches(config, "mcp.example.com")
    # The tokens are stored here, and in no file; each has a name of its own.
    assert len(stored) == len(set(stored.values())) == 3
    assert "token: stored" in (left.root / cfg.OVERRIDE_NAME).read_text()
    # All of it was shown: nothing is left to approve, the remote included.
    assert approval.is_approved(config)
    assert not approval.pin_changes(config, approval.remotes_text(config))
    first, second = commands
    assert first[-1].startswith("/agbox-project-setup the user left")
    assert second[-1].startswith("/agbox-project-setup agbox applied your proposal")
    assert not agentsetup.pending(config)


def test_what_gets_no_token_is_left_out(
    left: cfg.Config, stored: dict[str, str]
) -> None:
    session(left, GIT + MINE, says=("y",) * 2, tokens=("",))
    config = cfg.load(left.root)
    assert config.git_access == {} and config.auth == {}
    assert config.local_env == {"MINE": "1"}


def test_a_refused_one_goes_back_to_the_agent(
    left: cfg.Config, stored: dict[str, str]
) -> None:
    commands = session(left, "host_values: {X: id}\n", MINE, says=("y",))
    assert "did not take your proposal" in commands[1][-1]
    assert commands[1][1:2] == CLAUDE.resume
    assert cfg.load(left.root).local_env == {"MINE": "1"}


@pytest.mark.parametrize(("texts", "says"), [((MINE,), ("n",)), ((None,), ())])
def test_the_run_ends_the_setup(
    left: cfg.Config,
    stored: dict[str, str],
    capsys: pytest.CaptureFixture[str],
    texts: tuple[str | None, ...],
    says: tuple[str, ...],
) -> None:
    session(left, *texts, says=says)
    assert not agentsetup.pending(left)
    assert "keeps the settings" in capsys.readouterr().err
    # From now on a proposal is held to the usual keys.
    session(left, MINE)
    assert "only you can change" in capsys.readouterr().err
    assert cfg.load(left.root).local_env == {}


def test_a_start_that_fails_puts_both_files_back(
    left: cfg.Config, stored: dict[str, str]
) -> None:
    both = MINE + "install: [{command: x, why: y}]\n" + GIT
    session(left, both, says=("y",) * 3, tokens=("a",), breaks=True)
    config = cfg.load(left.root)
    assert config.texts == left.texts
    assert not (left.root / cfg.OVERRIDE_NAME).exists()
    assert approval.is_approved(config)
    assert not approval.pin_changes(config, approval.remotes_text(config))


def test_settings_that_give_something_start_the_agent_as_usual(
    left: cfg.Config, stored: dict[str, str]
) -> None:
    (left.root / cfg.OVERRIDE_NAME).write_text(
        "agent:\n  mcp:\n    claude:\n      mine: {command: x}\n"
    )
    config = cfg.load(left.root)
    approval.approve(config)
    commands = session(config, None)
    assert commands[0][-1].startswith("/agbox-self-analysis")
    assert not agentsetup.pending(config)
