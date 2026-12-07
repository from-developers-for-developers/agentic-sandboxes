# SPDX-License-Identifier: GPL-3.0-or-later
"""The command line, end to end through `cli.main`: routing and exit codes."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import cli, gitguard
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import domains, initialization, sandbox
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


def test_a_first_start_sets_the_folder_up_then_starts(tmp_path: Path) -> None:
    folder = tmp_path / "new"
    folder.mkdir()

    def init(start: Path, name: str | None, interactive: bool) -> int:
        cfg.create(start, "claude")
        return 0

    with (
        mock.patch("sys.stdin.isatty", return_value=True),
        mock.patch("sys.stdout.isatty", return_value=True),
        mock.patch.object(initialization, "init", side_effect=init) as setup,
        mock.patch.object(sandbox, "run", return_value=0) as run,
    ):
        assert agbox(folder) == 0
    setup.assert_called_once_with(folder, None, interactive=True)
    run.assert_called_once()


def test_without_a_terminal_a_first_start_says_to_run_init(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with mock.patch.object(initialization, "init") as setup:
        assert agbox(tmp_path) == 1
    setup.assert_not_called()
    assert "agbox init" in capsys.readouterr().err


def test_reset_asks_first_then_removes_this_folders_things(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes import approval, docker, generate

    config = cfg.load(root)
    config.state_dir.mkdir(parents=True, exist_ok=True)
    approval.approve(config)
    removed: dict[str, list[str]] = {}

    def remove(kind: str, names: list[str]) -> list[str]:
        removed[kind] = list(names)
        return []

    with (
        mock.patch.object(docker, "require_docker"),
        mock.patch.object(docker, "running_containers", return_value=[("c1", "n")]),
        mock.patch.object(docker, "remove", side_effect=remove),
    ):
        # No terminal and no --yes: refused, nothing removed.
        assert agbox(root, "reset") == 1
        assert removed == {}
        assert "add --yes" in capsys.readouterr().err
        assert agbox(root, "reset", "--yes") == 0
    assert removed["container"] == ["c1"]
    assert removed["image"] == [generate.image_name(config, CLAUDE)]
    assert removed["network"] == [docker.services_network(config)]
    assert removed["volume"] == []  # the login stays
    assert not config.state_dir.exists()
    assert approval.store(config).exists()
    with (
        mock.patch.object(docker, "require_docker"),
        mock.patch.object(docker, "running_containers", return_value=[]),
        mock.patch.object(docker, "remove", side_effect=remove),
    ):
        assert agbox(root, "reset", "--all", "--yes") == 0
    assert removed["volume"] == generate.home_volume_names(config, CLAUDE)
    assert not approval.store(config).exists()


def test_reset_says_what_it_could_not_remove(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes import docker

    def remove(kind: str, names: list[str]) -> list[str]:
        return ["agbox/x: image is being used"] if kind == "image" else []

    with (
        mock.patch.object(docker, "require_docker"),
        mock.patch.object(docker, "running_containers", return_value=[]),
        mock.patch.object(docker, "remove", side_effect=remove),
    ):
        assert agbox(root, "reset", "--yes") == 1
    assert "could not remove agbox/x: image is being used" in capsys.readouterr().err


def test_reset_removes_the_old_agbox_folder_but_not_through_a_link(
    root: Path, tmp_path: Path
) -> None:
    from agentic_sandboxes import docker

    (root / ".agbox").mkdir()
    (root / ".agbox" / "compose.yaml").write_text("old")
    patches = (
        mock.patch.object(docker, "require_docker"),
        mock.patch.object(docker, "running_containers", return_value=[]),
        mock.patch.object(docker, "remove", return_value=[]),
    )
    with patches[0], patches[1], patches[2]:
        assert agbox(root, "reset", "--yes") == 0
    assert not (root / ".agbox").exists()
    outside = tmp_path / "yours"
    outside.mkdir()
    (outside / "keep").write_text("x")
    (root / ".agbox").symlink_to(outside)
    with patches[0], patches[1], patches[2]:
        assert agbox(root, "reset", "--yes") == 0
    assert not (root / ".agbox").is_symlink()
    assert (outside / "keep").exists()


def test_a_git_hosts_token_is_set_read_and_cleared(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import io

    from agentic_sandboxes import credentials

    with mock.patch.object(credentials, "_keychain", return_value=False):
        # No terminal: one line, the user name filled in where it's fixed.
        with mock.patch("sys.stdin", io.StringIO("test-token\n")):
            assert agbox(root, "token", "set", "git", "bitbucket.org") == 0
        assert credentials.load("git-bitbucket.org") == "x-token-auth:test-token"
        with mock.patch("sys.stdin", io.StringIO("me:test-token\n")):
            assert agbox(root, "token", "set", "git", "git.example.com") == 0
        assert credentials.load("git-git.example.com") == "me:test-token"
        assert agbox(root, "token", "git", "bitbucket.org") == 0
        assert "for bitbucket.org is stored" in capsys.readouterr().out
        assert agbox(root, "token", "clear", "git", "bitbucket.org") == 0
        assert credentials.load("git-bitbucket.org") is None
        assert agbox(root, "token", "set", "git") == 1
        assert "name the git host" in capsys.readouterr().err
        # No user name where the host doesn't fix one, or no token: nothing kept.
        for line in ("test-token\n", ":test-token\n", "me:\n", "\n"):
            with mock.patch("sys.stdin", io.StringIO(line)):
                assert agbox(root, "token", "set", "git", "git.example.org") == 1
        assert credentials.load("git-git.example.org") is None
        assert "user:token" in capsys.readouterr().err


def test_a_git_prompt_ended_by_ctrl_d_stores_nothing() -> None:
    from agentic_sandboxes.cli.token import ask_git_secret

    def ended(prompt: str) -> str:
        raise EOFError

    assert ask_git_secret("git.example.org", ended, ended) is None
    assert ask_git_secret("bitbucket.org", lambda p: "", ended) is None


def test_a_start_with_a_git_host_off_the_outbound_list_says_to_allow_it(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes import credentials, docker
    from tests.helpers import edit_config

    edit_config(
        root, "git_repos: []\n", "git_repos: [https://git.example.org/t/a.git]\n"
    )
    with (
        mock.patch.object(credentials, "load", return_value="me:test-token"),
        mock.patch.object(docker, "require_docker"),
        mock.patch("agentic_sandboxes.approval.check"),
        mock.patch("agentic_sandboxes.gitguard.check"),
        mock.patch("agentic_sandboxes.buildguard.check"),
        mock.patch("agentic_sandboxes.hiddenguard.check"),
        mock.patch.object(sandbox, "_outdated") as outdated,
    ):
        assert agbox(root) == 1
    outdated.assert_not_called()
    assert "agbox allow git.example.org" in capsys.readouterr().err


def test_token_status_names_this_folders_git_hosts(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes import credentials
    from tests.helpers import edit_config

    edit_config(root, "git_repos: []\n", "git_repos: [git@bitbucket.org:t/a.git]\n")
    with mock.patch.object(credentials, "_keychain", return_value=False):
        assert agbox(root, "token") == 1
    out = capsys.readouterr().out
    assert "Claude Code's token is not stored" in out
    assert "git token for bitbucket.org is not stored; `agbox token set git" in out


def test_a_start_without_a_git_token_says_how_to_store_one(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes import credentials, docker
    from tests.helpers import edit_config

    edit_config(root, "git_repos: []\n", "git_repos: [git@bitbucket.org:t/a.git]\n")
    with (
        mock.patch.object(credentials, "_keychain", return_value=False),
        mock.patch.object(docker, "require_docker"),
        mock.patch("agentic_sandboxes.approval.check"),
        mock.patch("agentic_sandboxes.gitguard.check"),
        mock.patch("agentic_sandboxes.buildguard.check"),
        mock.patch("agentic_sandboxes.hiddenguard.check"),
        mock.patch.object(sandbox, "_outdated") as outdated,
    ):
        assert agbox(root) == 1
    outdated.assert_not_called()  # stopped before any build
    err = capsys.readouterr().err
    assert "git_repos needs a token for bitbucket.org" in err
    assert "agbox token set git bitbucket.org" in err
    assert "Access tokens" in err
