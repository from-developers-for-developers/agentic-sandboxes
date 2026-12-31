# SPDX-License-Identifier: GPL-3.0-or-later
"""The agent's proposal, end to end through `sandbox.run`: asked about when
the session ends, applied on a yes, verified by the agent started again."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import approval, outbound, proposal, review, selfanalysis
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import proposals, sandbox
from agentic_sandboxes.errors import AgboxError
from tests.helpers import project

INSTALL = "install: [{command: make, why: the build uses it}]\n"
RESUMED = [*CLAUDE.command, *CLAUDE.resume]
VERIFIES = "/agbox-self-analysis agbox applied your proposal"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = project(tmp_path)
    approval.approve(cfg.load(root), pins=False)
    return root


@pytest.fixture
def terminal() -> Iterator[mock.MagicMock]:
    """A terminal; yields the stand-in for flushing what was typed ahead."""
    with (
        mock.patch.object(proposals.sys, "stdin") as stdin,
        mock.patch.object(review.termios, "tcflush") as flush,
    ):
        stdin.isatty.return_value = True
        yield flush


class Sessions:
    """Stands in for the agent's sessions: each writes the next proposal
    (None: none) and records the command it was started with. Going on with
    a conversation ends with the code `resumed`."""

    def __init__(self, *texts: str | None, resumed: int = 0) -> None:
        self.texts = list(texts)
        self.resumed = resumed
        self.commands: list[list[str]] = []

    def __call__(self, config: cfg.Config, compose: Path, args: list[str]) -> int:
        self.commands.append(args[3:])
        if self.resumed and CLAUDE.resume[0] in args:
            return self.resumed
        text = self.texts.pop(0) if self.texts else None
        if text is not None:
            folder = proposal.folder(config)
            folder.mkdir(parents=True, exist_ok=True)
            (folder / proposal.FILE_NAME).write_text(text)
        return 0


def start(
    root: Path,
    sessions: Sessions,
    answers: list[str],
    prepare: Callable[..., Path] | None = None,
    command: list[str] = CLAUDE.command,
    analyse: bool = True,
    verify: bool = True,
) -> int:
    with (
        mock.patch.object(sandbox, "prepare", prepare or (lambda c, a: Path("x"))),
        mock.patch.object(sandbox, "_compose", sessions),
        mock.patch.object(sandbox, "_requests", return_value=None),
        mock.patch.object(sandbox.workspace_cli, "after_session"),
        mock.patch("builtins.input", side_effect=answers),
    ):
        return sandbox.run(
            cfg.load(root), CLAUDE, command, analyse=analyse, verify=verify
        )


def test_a_yes_applies_it_and_the_agent_verifies_it(
    root: Path, terminal: mock.MagicMock
) -> None:
    sessions = Sessions(INSTALL, None)
    assert start(root, sessions, ["y"]) == 0
    terminal.assert_called_once()  # what was typed before the question is dropped
    config = cfg.load(root)
    assert config.install == ["make"]
    assert "- make  # the build uses it" in (root / cfg.CONFIG_NAME).read_text()
    assert approval.approved_settings(config) == config.texts[cfg.CONFIG_NAME]
    first, second = sessions.commands
    assert first[-1] == selfanalysis.prompt(CLAUDE, selfanalysis.FIRST)
    assert second[:-1] == RESUMED  # in the same conversation
    assert second[-1].startswith(VERIFIES)
    assert not proposal.pending(config)


def test_a_no_changes_nothing_and_ends_the_run(root: Path, terminal: None) -> None:
    before = (root / cfg.CONFIG_NAME).read_text()
    sessions = Sessions(INSTALL)
    start(root, sessions, ["n"])
    assert (root / cfg.CONFIG_NAME).read_text() == before
    assert len(sessions.commands) == 1
    assert not proposal.pending(cfg.load(root))


def test_a_no_after_a_yes_applies_nothing(
    root: Path, terminal: mock.MagicMock, capsys: pytest.CaptureFixture[str]
) -> None:
    before = (root / cfg.CONFIG_NAME).read_text()
    domains = "domains: [{name: crates.io, why: cargo}, {name: docs.rs, why: docs}]\n"
    start(root, Sessions(INSTALL + domains), ["y", "", "n"])  # Enter asks again
    assert terminal.call_count == 2  # nothing typed ahead answers either
    err = capsys.readouterr().err
    assert "2 of 3" in err and "stopped at 2 of 3" in err and "docs.rs" not in err
    config = cfg.load(root)
    assert (root / cfg.CONFIG_NAME).read_text() == before
    assert not outbound.reaches(config, "crates.io")
    assert not proposal.pending(config)


def test_the_hosts_agreed_to_go_on_the_list_not_in_the_folder(
    root: Path, terminal: None
) -> None:
    before = (root / cfg.CONFIG_NAME).read_text()
    domains = "domains: [{name: crates.io, why: cargo}, {name: docs.rs, why: docs}]\n"
    start(root, Sessions(domains, None), ["y", "y"])
    config = cfg.load(root)
    assert outbound.reaches(config, "crates.io") and outbound.reaches(config, "docs.rs")
    assert (root / cfg.CONFIG_NAME).read_text() == before


def test_a_proposal_asking_for_more_is_dropped_unasked(
    root: Path, terminal: None, capsys: pytest.CaptureFixture[str]
) -> None:
    sessions = Sessions('security: {host_ports: [22]}\n"\\e[2J": x\n')
    start(root, sessions, [])  # input() is never called
    err = capsys.readouterr().err
    assert "only you can change" in err
    assert "\x1b" not in err and "`\\x1b[2J`" in err  # shown, not obeyed
    assert not cfg.load(root).host_ports


def test_without_a_terminal_it_waits_for_the_next_start(root: Path) -> None:
    with mock.patch.object(proposals.sys, "stdin") as stdin:
        stdin.isatty.return_value = False
        start(root, Sessions(INSTALL), [])
    assert proposal.pending(cfg.load(root))


def test_a_sandbox_that_wont_start_gets_the_old_settings_back(
    root: Path, terminal: None
) -> None:
    def prepare(config: cfg.Config, agent: object) -> Path:
        if config.install:
            # Host output, such as compose quoting the folder's hidden .env.
            raise AgboxError("invalid hostPort: s3cret-from-env")
        return Path("x")

    sessions = Sessions(INSTALL, None)
    start(root, sessions, ["y"], prepare)
    assert cfg.load(root).install == []
    told = sessions.commands[1][-1]
    assert "could not start the sandbox with your proposal" in told
    assert "s3cret" not in told  # the error stays on this machine


def test_it_stops_starting_the_agent_again_after_the_rounds(
    root: Path, terminal: None
) -> None:
    texts = [
        f"install: [{{command: step{n}, why: more}}]\n"
        for n in range(sandbox.ROUNDS + 1)
    ]
    sessions = Sessions(*texts)
    start(root, sessions, ["y"] * sandbox.ROUNDS)
    assert len(sessions.commands) == sandbox.ROUNDS + 1
    assert proposal.pending(cfg.load(root))  # asked about at the next start


def leave(root: Path) -> None:
    """A proposal from a session before this run."""
    folder = proposal.folder(cfg.load(root))
    folder.mkdir(parents=True, exist_ok=True)
    (folder / proposal.FILE_NAME).write_text(INSTALL)


@pytest.mark.parametrize("command", [CLAUDE.command, RESUMED])
def test_a_leftover_proposal_is_verified_in_the_last_conversation(
    root: Path, terminal: None, command: list[str]
) -> None:
    leave(root)
    sessions = Sessions()
    start(root, sessions, ["y"], command=command, analyse=command != RESUMED)
    ((*started, message),) = sessions.commands
    assert started == RESUMED
    assert message.startswith(VERIFIES)


def test_a_resumed_session_goes_on_after_a_yes(root: Path, terminal: None) -> None:
    sessions = Sessions(INSTALL, None)
    start(root, sessions, ["y"], command=RESUMED, analyse=False)
    first, second = sessions.commands
    assert first == RESUMED  # no self-analysis put into your session
    assert second[:-1] == RESUMED
    assert second[-1].startswith(VERIFIES)


def test_your_own_arguments_are_not_started_again(root: Path, terminal: None) -> None:
    command = [*CLAUDE.command, "--model", "opus"]
    sessions = Sessions(INSTALL)
    start(root, sessions, ["y"], command=command, analyse=False, verify=False)
    assert sessions.commands == [command]
    assert cfg.load(root).install == ["make"]


def test_without_the_self_analysis_it_goes_on_with_no_message(
    root: Path, terminal: None
) -> None:
    settings = root / cfg.CONFIG_NAME
    text = settings.read_text()
    assert "self_analysis: true" in text
    settings.write_text(text.replace("self_analysis: true", "self_analysis: false"))
    approval.approve(cfg.load(root), pins=False)
    sessions = Sessions(INSTALL, None)
    start(root, sessions, ["y"])
    assert sessions.commands == [CLAUDE.command, RESUMED]


@pytest.mark.parametrize("starts", [True, False])
def test_without_a_conversation_the_check_starts_a_new_one(
    root: Path, terminal: None, starts: bool
) -> None:
    def prepare(config: cfg.Config, agent: object) -> Path:
        if config.install and not starts:
            raise AgboxError("no")
        return Path("x")

    leave(root)
    sessions = Sessions(resumed=CLAUDE.resume_failed)
    assert start(root, sessions, ["y"], prepare) == 0
    first, second = sessions.commands
    assert first[:-1] == RESUMED
    assert second == [*CLAUDE.command, first[-1]]  # the same message, once
    assert cfg.load(root).install == (["make"] if starts else [])


@pytest.mark.parametrize(("code", "within"), [(130, 60), (1, 0)])
def test_a_conversation_that_ended_badly_is_not_started_anew(
    root: Path, terminal: None, code: int, within: int
) -> None:
    leave(root)
    sessions = Sessions(resumed=code)
    with mock.patch.object(sandbox, "RESUME_FAILS_WITHIN", within):
        assert start(root, sessions, ["y"]) == code
    assert len(sessions.commands) == 1
