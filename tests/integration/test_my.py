# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox my`: your personal sandbox, linked to no project."""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import approval, credentials, docker, personal, tui, workspace
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import main, sandbox
from agentic_sandboxes.cli import workspace as workspace_cli
from tests.helpers import ScriptedUI, project
from tests.integration.test_projects_flow import Volumes

CLAUDE_CODE, CODEX_CLI = range(2)
LISTED, OPEN = range(2)
ASK, LIVE = range(2)


@pytest.fixture(autouse=True)
def _signed_in() -> Iterator[None]:
    """A token stored, and `cli.main`'s settings undone after."""
    credentials.store("claude", "test-token")
    with (
        mock.patch.object(workspace_cli, "started_in", None),
        mock.patch.object(workspace_cli, "agbox", "agbox"),
        mock.patch.object(docker, "require_docker"),
    ):
        yield


def my(*words: str, answers: tuple[object, ...] = (), terminal: bool = True) -> int:
    ui = ScriptedUI(*answers)
    with (
        mock.patch.object(tui, "Terminal", return_value=ui),
        mock.patch("sys.stdin.isatty", return_value=terminal),
        mock.patch("sys.stdout.isatty", return_value=terminal),
    ):
        code = main(["my", *words])
    assert ui.answers == []
    return code


@pytest.fixture
def started() -> Iterator[mock.MagicMock]:
    with mock.patch.object(sandbox, "run", return_value=0) as run:
        yield run


@pytest.mark.parametrize(("answer", "outbound"), [(LISTED, "strict"), (OPEN, "open")])
def test_the_first_time_makes_it_and_starts_the_agent(
    started: mock.MagicMock, answer: int, outbound: str
) -> None:
    assert my(answers=(CLAUDE_CODE, answer, ASK)) == 0
    root = Path.home() / ".agbox" / "my"
    assert personal.folder() == root.resolve()
    config = started.call_args.args[0]
    assert config.root == root.resolve()
    assert config.outbound == outbound
    assert config.exchanged == ["files"] and not config.live
    assert approval.is_approved(config)
    assert (root / "files").is_dir()
    # A repository with a commit, which never holds the files exchanged.
    (root / "files" / "a.txt").write_text("a")
    listed = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert listed.stdout == ""
    workspace.check_repositories(config)
    assert "files/" in (root / "CLAUDE.md").read_text()
    assert "@AGBOX-RULES.md" in (root / "CLAUDE.md").read_text()


def test_it_can_run_codex(started: mock.MagicMock) -> None:
    credentials.store("codex", "sk-test-made-up")
    assert my(answers=(CODEX_CLI, LISTED, ASK)) == 0
    config = started.call_args.args[0]
    assert config.agents == ["codex"]
    told = (config.root / "AGENTS.md").read_text()
    assert "files/" in told and "AGBOX-RULES.md" in told
    assert not (config.root / "CLAUDE.md").exists()


def test_an_agent_added_later_is_told_about_the_folder_too(
    started: mock.MagicMock, tmp_path: Path
) -> None:
    my(answers=(CLAUDE_CODE, LISTED, ASK))
    root = personal.folder()
    (root / "CLAUDE.md").write_text("mine\n")
    assert cfg.add_agent(root, "codex")
    my("agent", "codex")
    told = (root / "AGENTS.md").read_text()
    assert "files/" in told and "AGBOX-RULES.md" in told
    assert "files/" not in (root / "CLAUDE.md").read_text()  # yours to edit
    patch = tmp_path / "patch"  # what the start brings into the clone
    workspace.uncommitted(workspace.Clone.of(cfg.load(root)), root, patch)
    assert "+++ b/AGENTS.md" in patch.read_text()


def test_an_instruction_file_is_never_written_through_a_link(
    started: mock.MagicMock, tmp_path: Path
) -> None:
    my(answers=(CLAUDE_CODE, LISTED, ASK))
    root = personal.folder()
    (root / "AGENTS.md").symlink_to(tmp_path / "outside")
    assert cfg.add_agent(root, "codex")
    my("agent", "codex")
    assert not (tmp_path / "outside").exists()


def test_files_may_cross_by_themselves(started: mock.MagicMock) -> None:
    assert my(answers=(CLAUDE_CODE, LISTED, LIVE)) == 0
    config = started.call_args.args[0]
    assert config.live
    assert approval.is_approved(config)
    tracked = workspace.git(config.root, "ls-files") or ""
    assert cfg.OVERRIDE_NAME not in tracked.split()


def test_later_it_asks_nothing_and_takes_any_command(started: mock.MagicMock) -> None:
    my(answers=(CLAUDE_CODE, LISTED, ASK))
    assert my("resume") == 0
    assert started.call_args.args[2] == CLAUDE.command + CLAUDE.resume
    assert my("--", "--model", "opus") == 0
    assert started.call_args.args[2] == [*CLAUDE.command, "--model", "opus"]
    with mock.patch("agentic_sandboxes.cli.main.domains.show", return_value=0) as show:
        assert my("domains") == 0
    assert show.call_args.args[0].root == personal.folder()


def test_a_project_s_settings_play_no_part(
    started: mock.MagicMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(project(tmp_path))
    my(answers=(CLAUDE_CODE, LISTED, ASK))
    assert started.call_args.args[0].root == personal.folder()


def test_stopped_at_the_question_nothing_is_written(started: mock.MagicMock) -> None:
    def stop(_: object) -> int:
        raise tui.AbortedError

    assert my(answers=(stop,)) == 130
    assert not (Path.home() / ".agbox").exists()
    started.assert_not_called()


def test_it_is_not_set_up_without_a_terminal(
    started: mock.MagicMock, capsys: pytest.CaptureFixture[str]
) -> None:
    assert my(terminal=False) == 1
    assert "run `agbox my` in a terminal first" in capsys.readouterr().err
    started.assert_not_called()


def test_a_set_up_stopped_half_way_is_finished(started: mock.MagicMock) -> None:
    personal.create("claude", "strict", {})
    assert my() == 0
    assert (personal.folder() / "files").is_dir()
    workspace.check_repositories(cfg.load(personal.folder()))


def test_git_without_a_name_still_commits(
    started: mock.MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    assert my(answers=(CLAUDE_CODE, LISTED, ASK)) == 0
    workspace.check_repositories(started.call_args.args[0])


@pytest.mark.parametrize("words", [["-C", "/tmp", "my"], ["my", "my"]])
def test_what_makes_no_sense_with_it_is_refused(words: list[str]) -> None:
    with pytest.raises(SystemExit):
        main(words)
    assert not (Path.home() / ".agbox").exists()


# ---- files, through the helper's own script


@pytest.fixture
def exchange(
    started: mock.MagicMock, tmp_path: Path
) -> Iterator[tuple[cfg.Config, Path, Path]]:
    """The sandbox once started: (settings, files here, files there)."""
    my(answers=(CLAUDE_CODE, LISTED, ASK))
    config = started.call_args.args[0]
    volumes = Volumes(tmp_path / "volumes")
    with (
        mock.patch.object(docker, "run_helper", volumes.run_helper),
        mock.patch.object(docker, "volume_exists", volumes.exists),
        mock.patch.object(docker, "image_exists", return_value=True),
        mock.patch.object(docker, "running_containers", return_value=[]),
    ):
        workspace_cli.fill(config, CLAUDE)  # with nothing in files/ yet
        there = volumes.path(workspace.volume_name(config)) / "files"
        yield config, config.root / "files", there


def end_session(config: cfg.Config, *answers: object, terminal: bool = True) -> None:
    ui = ScriptedUI(*answers)
    with (
        mock.patch.object(workspace_cli.tui, "Terminal", return_value=ui),
        mock.patch("sys.stdin.isatty", return_value=terminal),
        mock.patch("sys.stdout.isatty", return_value=terminal),
    ):
        workspace_cli.after_session(config)
    assert ui.answers == []


def test_your_files_go_in(exchange: tuple[cfg.Config, Path, Path]) -> None:
    config, here, there = exchange
    assert there.is_dir()
    (here / "mine.txt").write_text("mine\n")
    assert workspace_cli.push(config) == 0
    assert (there / "mine.txt").read_text() == "mine\n"


def test_the_agent_s_files_come_out_once_agreed(
    exchange: tuple[cfg.Config, Path, Path],
) -> None:
    config, here, there = exchange
    (there / "keep.txt").write_text("k\n")
    (there / "leave.txt").write_text("l\n")
    end_session(config, [0])
    assert (here / "keep.txt").read_text() == "k\n"
    assert not (here / "leave.txt").exists()


def test_a_session_that_left_no_files_asks_nothing(
    exchange: tuple[cfg.Config, Path, Path],
) -> None:
    end_session(exchange[0])


def test_without_a_terminal_nothing_is_stored(
    exchange: tuple[cfg.Config, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    config, here, there = exchange
    (there / "new.txt").write_text("n\n")
    end_session(config, terminal=False)
    assert list(here.iterdir()) == []
    assert "changed 1 file(s) of files" in capsys.readouterr().err


def test_a_link_the_agent_left_is_never_stored(
    exchange: tuple[cfg.Config, Path, Path],
) -> None:
    config, here, there = exchange
    (there / "link").symlink_to("/etc/passwd")
    end_session(config)
    assert list(here.iterdir()) == []
