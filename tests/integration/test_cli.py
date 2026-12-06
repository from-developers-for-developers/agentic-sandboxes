# SPDX-License-Identifier: GPL-3.0-or-later
"""The command line, end to end through `cli.main`: routing and exit codes."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import cli, gitguard
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import domains, sandbox
from agentic_sandboxes.errors import AgboxError
from tests.helpers import project


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return project(tmp_path)


def agbox(root: Path, *args: str) -> int:
    return cli.main(["-C", str(root), *args])


def test_agbox_alone_starts_the_default_agent_with_passthrough(root: Path) -> None:
    with mock.patch.object(sandbox, "run", return_value=0) as run:
        assert agbox(root) == 0
        assert agbox(root, "agent", "--", "--resume") == 0
    assert run.call_args_list[0].args[2] == CLAUDE.command
    assert run.call_args_list[1].args[2] == [*CLAUDE.command, "--resume"]
    # Only the agent alone may start with the self-analysis, not your command.
    assert [call.kwargs["analyse"] for call in run.call_args_list] == [True, False]


def test_the_agents_exit_code_is_agboxs(root: Path) -> None:
    with mock.patch.object(sandbox, "run", return_value=3):
        assert agbox(root) == 3


def test_arguments_after_dashes_are_only_for_the_agent(root: Path) -> None:
    with pytest.raises(SystemExit) as stopped:
        agbox(root, "bash", "--", "x")
    assert stopped.value.code == 2


def test_a_missing_folder_after_c_is_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as stopped:
        cli.main(["-C", str(tmp_path / "nope"), "domains"])
    assert stopped.value.code == 2
    assert "no such folder" in capsys.readouterr().err


def test_problems_the_user_can_fix_exit_1_and_ctrl_c_130(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with mock.patch.object(sandbox, "run", side_effect=AgboxError("fix this")):
        assert agbox(root) == 1
    assert "agbox: fix this" in capsys.readouterr().err
    with mock.patch.object(sandbox, "run", side_effect=KeyboardInterrupt):
        assert agbox(root) == 130


def test_approve_lists_what_git_would_run(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with mock.patch.object(gitguard, "unapproved", return_value=["core.fsmonitor"]):
        assert agbox(root, "approve") == 0
    assert "approving what git would run: core.fsmonitor" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("args", "target", "expected"),
    [
        (("allow", "a.com"), "change", ((["a.com"], True, False))),
        (("deny", "--global", "a.com"), "change", ((["a.com"], False, True))),
        (("domains",), "show", ()),
        (("blocked",), "blocked", ()),
    ],
)
def test_outbound_commands_reach_their_handlers(
    root: Path, args: tuple[str, ...], target: str, expected: tuple[object, ...]
) -> None:
    with mock.patch.object(domains, target, return_value=0) as handler:
        assert agbox(root, *args) == 0
    assert handler.call_args.args[1:] == expected


@pytest.mark.parametrize("name", ["bash", "shell"])
def test_shell_is_bash(root: Path, name: str) -> None:
    with mock.patch.object(sandbox, "bash", return_value=0) as bash:
        assert agbox(root, name, "--new") == 0
    assert bash.call_args.kwargs == {"new": True}
