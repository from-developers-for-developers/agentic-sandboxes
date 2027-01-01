# SPDX-License-Identifier: GPL-3.0-or-later
"""The command line, end to end through `cli.main`: routing and exit codes."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import cli, progress
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import domains, initialization, sandbox
from agentic_sandboxes.errors import AgboxError
from agentic_sandboxes.providers.keychain import Keychain
from tests.helpers import commit, project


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
    assert [call.kwargs["verify"] for call in run.call_args_list] == [True, False]


def test_resume_goes_on_with_the_last_session(root: Path) -> None:
    with mock.patch.object(sandbox, "run", return_value=3) as run:
        assert agbox(root, "resume") == 3
        assert agbox(root, "resume", "claude", "--", "--fork-session") == 3
    resumed = [*CLAUDE.command, "--continue"]
    assert run.call_args_list[0].args[1:] == (CLAUDE, resumed)
    assert run.call_args_list[1].args[2] == [*resumed, "--fork-session"]
    # The session is yours to go on with: no self-analysis is put into it.
    assert not any(call.kwargs.get("analyse") for call in run.call_args_list)
    # But a proposal you accept is checked, unless the arguments are yours.
    assert [call.kwargs["verify"] for call in run.call_args_list] == [True, False]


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
    from agentic_sandboxes import approval, docker, generate, workspace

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
    assert removed["volume"] == []  # the agent's home stays
    assert not config.state_dir.exists()
    assert approval.store(config).exists()
    with (
        mock.patch.object(docker, "require_docker"),
        mock.patch.object(docker, "running_containers", return_value=[]),
        mock.patch.object(docker, "remove", side_effect=remove),
        mock.patch.object(docker, "volumes_starting", return_value=["old-clone"]),
    ):
        assert agbox(root, "reset", "--all", "--yes") == 0
    # The homes, and the clones: the main one, and those of projects.
    assert removed["volume"] == [
        *generate.home_volume_names(config, CLAUDE),
        workspace.volume_name(config),
        "old-clone",
    ]
    assert not approval.store(config).exists()


def test_state_an_older_agbox_kept_is_named_and_never_deleted(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes import docker, workspace

    config = cfg.load(root)
    kept = workspace.folder(config) / "ww"
    kept.mkdir(parents=True)
    note = workspace.folder(config) / "copied.json"
    note.write_text("{}")
    assert workspace.left_state(config) is None  # empty: nothing to say
    (kept / "state").write_text("x")
    assert workspace.left_state(config) == kept
    with (
        mock.patch.object(docker, "require_docker"),
        mock.patch.object(docker, "running_containers", return_value=[]),
        mock.patch.object(docker, "remove", return_value=[]),
        mock.patch.object(docker, "volumes_starting", return_value=[]),
    ):
        assert agbox(root, "reset", "--all", "--yes") == 0
    assert (kept / "state").read_text() == "x"
    assert not note.exists()
    assert f"kept: {kept}" in capsys.readouterr().err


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


def test_reset_keeps_the_files_of_the_shared_folder(root: Path) -> None:
    from agentic_sandboxes import docker

    shared = root / cfg.SHARED
    shared.mkdir(parents=True)
    (shared / "mine").write_text("x")
    (root / ".agbox" / "compose.yaml").write_text("old")
    with (
        mock.patch.object(docker, "require_docker"),
        mock.patch.object(docker, "running_containers", return_value=[]),
        mock.patch.object(docker, "remove", return_value=[]),
    ):
        assert agbox(root, "reset", "--yes") == 0
    assert (shared / "mine").read_text() == "x"
    assert not (root / ".agbox" / "compose.yaml").exists()


def _remote(root: Path, name: str, url: str) -> None:
    import subprocess

    if not (root / ".git").exists():
        subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "remote", "add", name, url], check=True)


def _auth(root: Path, auth_yaml: str, access_yaml: str = "") -> None:
    from tests.helpers import edit_config

    edit_config(root, "auth: {}\n", "auth:\n" + auth_yaml)
    if access_yaml:
        edit_config(root, "  access: {}\n", "  access:\n" + access_yaml)


def test_an_auth_token_is_set_shown_and_cleared(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import io

    from agentic_sandboxes import credentials

    _auth(root, "  bb:\n    token: stored\n", "    origin: bb\n")
    name = cfg.load(root).auth["bb"].token_name
    with mock.patch.object(Keychain, "available", return_value=False):
        assert agbox(root, "auth") == 1  # not stored yet
        assert "bb: token, not stored (`agbox auth set bb`)" in capsys.readouterr().out
        # No terminal: one line; a token alone goes with the default user.
        with mock.patch("sys.stdin", io.StringIO("test-token\n")):
            assert agbox(root, "auth", "set", "bb") == 0
        assert credentials.load(name) == "x-token-auth:test-token"
        with mock.patch("sys.stdin", io.StringIO("me:test-token\n")):
            assert agbox(root, "auth", "set", "bb") == 0
        assert credentials.load(name) == "me:test-token"
        capsys.readouterr()
        assert agbox(root, "auth") == 0
        assert "bb: token, stored" in capsys.readouterr().out
        assert agbox(root, "auth", "clear", "bb") == 0
        assert credentials.load(name) is None
        # No user name, or no token: nothing kept.
        for line in (":test-token\n", "me:\n", "\n"):
            with mock.patch("sys.stdin", io.StringIO(line)):
                assert agbox(root, "auth", "set", "bb") == 1
        assert credentials.load(name) is None
        capsys.readouterr()
        assert agbox(root, "auth", "set", "nope") == 1
        assert "`nope` is not in auth (bb)" in capsys.readouterr().err


def test_an_ssh_key_is_refused_with_how_to_make_a_token(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from tests.helpers import public_key

    _auth(root, f"  deploy:\n    ssh: {public_key(b'k')}\n")
    assert agbox(root, "auth", "set", "deploy") == 1
    assert "`ssh:` is gone" in capsys.readouterr().err


def test_the_old_token_git_words_say_where_they_went(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert agbox(root, "token", "set", "git") == 1
    assert "agbox auth" in capsys.readouterr().err


def test_a_token_is_for_one_folder(root: Path, tmp_path: Path) -> None:
    (tmp_path / "other").mkdir()
    other = project(tmp_path / "other")
    for folder in (root, other):
        _auth(folder, "  bb:\n    token: stored\n")
    assert cfg.load(root).auth["bb"].token_name != cfg.load(other).auth["bb"].token_name


def test_a_git_prompt_ended_by_ctrl_d_stores_nothing() -> None:
    from agentic_sandboxes.cli.auth import ask_secret

    def ended(prompt: str) -> str:
        raise EOFError

    assert ask_secret("bb", ended, ended) is None
    assert ask_secret("bb", lambda p: "", ended) is None


def _start(root: Path) -> mock.MagicMock:
    """Start up to the build, a stored token for every remote."""
    from agentic_sandboxes import credentials, docker

    commit(root)
    with (
        mock.patch.object(credentials, "load", return_value="me:test-token"),
        mock.patch.object(sandbox, "_token", return_value="sk-ant-oat01-test"),
        mock.patch.object(docker, "require_docker"),
        mock.patch("agentic_sandboxes.approval.check"),
        mock.patch("agentic_sandboxes.buildguard.check"),
        mock.patch.object(sandbox, "_outdated") as outdated,
    ):
        assert agbox(root) == 1
    return outdated


def test_a_start_without_the_agent_s_token_stops_before_any_build(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes import credentials, docker

    commit(root)
    with (
        mock.patch.object(credentials, "load", return_value=None),
        mock.patch.object(docker, "require_docker"),
        mock.patch("agentic_sandboxes.approval.check"),
        mock.patch("agentic_sandboxes.buildguard.check"),
        mock.patch.object(sandbox, "_outdated") as outdated,
    ):
        assert agbox(root) == 1
    outdated.assert_not_called()
    err = capsys.readouterr().err
    assert "needs its token stored on this machine" in err
    assert "agbox token setup" in err


def test_a_start_with_a_token_for_a_host_off_the_outbound_list_says_to_allow_it(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _remote(root, "work", "https://git.example.org/t/a.git")
    _auth(root, "  work:\n    token: stored\n", "    work: work\n")
    _start(root).assert_not_called()
    assert "agbox allow git.example.org" in capsys.readouterr().err


def test_a_start_without_a_stored_token_and_no_terminal_says_what_to_run(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes import credentials, docker

    _remote(root, "work", "https://github.com/t/a.git")
    _auth(root, "  gh:\n    token: stored\n", "    work: gh\n")
    commit(root)
    with (
        mock.patch.object(credentials, "load", return_value=None),
        mock.patch.object(sandbox, "_token", return_value="sk-ant-oat01-test"),
        mock.patch.object(docker, "require_docker"),
        mock.patch("agentic_sandboxes.approval.check"),
        mock.patch("agentic_sandboxes.buildguard.check"),
        mock.patch("sys.stdin.isatty", return_value=False),
        mock.patch.object(sandbox, "_outdated") as outdated,
    ):
        assert agbox(root) == 1
    outdated.assert_not_called()
    assert "run `agbox auth set gh` on this machine" in capsys.readouterr().err


def test_agbox_approve_shows_what_changed_in_the_remotes(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import subprocess

    from agentic_sandboxes import approval

    _remote(root, "origin", "https://example.com/team/app.git")
    _auth(root, "  bb:\n    token: stored\n", "    origin: bb\n")
    approval.approve(cfg.load(root))
    subprocess.run(
        ["git", "-C", str(root), "remote", "set-url", "origin", "https://x.test/y.git"],
        check=True,
    )
    assert agbox(root, "approve") == 0
    out = capsys.readouterr().out
    assert (
        "approving: remote origin: example.com/team/app "
        "(https://example.com/team/app.git) → "
        "https://x.test/y.git, gets bb"
    ) in out


@pytest.mark.parametrize(
    "args", [["-v", "agent"], ["agent", "--verbose"], ["-v"], ["--verbose", "bash"]]
)
def test_verbose_before_or_after_the_command(
    root: Path, monkeypatch: pytest.MonkeyPatch, args: list[str]
) -> None:
    monkeypatch.setenv(progress.VARIABLE, "")  # put back as it was afterwards
    with (
        mock.patch.object(sandbox, "run", return_value=0),
        mock.patch.object(sandbox, "bash", return_value=0),
    ):
        assert agbox(root, *args) == 0
    assert progress.enabled()


def test_not_verbose_unless_asked(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(progress.VARIABLE, "")  # put back as it was afterwards
    with mock.patch.object(sandbox, "run", return_value=0):
        assert agbox(root, "agent") == 0
    assert not progress.enabled()


def test_verbose_says_what_happens_after_the_agent_exits(
    root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(progress.VARIABLE, "1")
    config = cfg.find(root)
    with (
        mock.patch.object(sandbox, "_ready", return_value=(config, root, None, "")),
        mock.patch.object(sandbox, "_new_container", return_value=lambda: True),
        mock.patch.object(sandbox, "_compose", return_value=0),
        mock.patch.object(sandbox.proposals, "offer", return_value=None),
        mock.patch.object(sandbox, "_requests", return_value=None),
        mock.patch.object(sandbox.workspace_cli, "after_session"),
        mock.patch.object(sandbox, "drop_token"),
    ):
        assert sandbox.run(config, CLAUDE, ["bash"]) == 0
    err = capsys.readouterr().err
    for line in (
        "the container exited (code 0)",
        "looking for what the agent proposed",
        "removing the tokens' copies the start mounted: ",
    ):
        assert line in err


def test_push_and_pull_replaced_sync_and_fetch(root: Path) -> None:
    from agentic_sandboxes.cli import workspace as workspace_cli

    with (
        mock.patch.object(workspace_cli, "push", return_value=0) as push,
        mock.patch.object(workspace_cli, "pull", return_value=0) as pull,
    ):
        assert agbox(root, "push") == agbox(root, "push", "--force") == 0
        assert agbox(root, "pull") == agbox(root, "pull", "--prune") == 0
    assert [c.args[1:] for c in push.call_args_list] == [(False,), (True,)]
    assert [c.args[1:] for c in pull.call_args_list] == [(False, False), (True, False)]
    for gone in ("sync", "fetch"):
        with pytest.raises(SystemExit) as stopped:
            agbox(root, gone)
        assert stopped.value.code == 2
