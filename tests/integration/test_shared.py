# SPDX-License-Identifier: GPL-3.0-or-later
"""The shared folder, through the helper's own script: files crossing one by
one, when you ask and by themselves (`sandbox.shared: live`)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import copied, docker, livefiles, shared, workspace
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import initialization
from agentic_sandboxes.cli import workspace as workspace_cli
from agentic_sandboxes.errors import AgboxError
from tests.helpers import project
from tests.integration.test_projects_flow import (
    Volumes,
    clone_of,
    git,
    sandbox,
    volumes,  # noqa: F401 (a fixture)
)

Sides = tuple[cfg.Config, Path, Path]


@pytest.fixture
def sides(tmp_path: Path, volumes: Volumes) -> Sides:  # noqa: F811
    """A sandbox once started: (settings, the folder here, the one there)."""
    config = sandbox(tmp_path / "work")
    workspace_cli.fill(config, CLAUDE)
    there = clone_of(volumes, config, None) / cfg.SHARED
    return config, config.root / cfg.SHARED, there


def files(folder: Path) -> dict[str, str]:
    return {
        p.relative_to(folder).as_posix(): p.read_text()
        for p in folder.rglob("*")
        if p.is_file() and not p.is_symlink()
    }


def exchange(config: cfg.Config) -> list[str]:
    config.live = True
    return workspace_cli.exchange_for_session(config, CLAUDE)


def test_it_is_on_both_sides_and_git_ignores_it(sides: Sides) -> None:
    config, here, there = sides
    (here / "a").write_text("a")
    (there / "b").write_text("b")
    assert git(config.root, "status", "--porcelain") == ""
    assert git(there.parents[1], "status", "--porcelain") == ""


def test_an_unused_folder_costs_a_start_no_look(sides: Sides) -> None:
    with mock.patch.object(
        workspace_cli, "_changes", side_effect=AssertionError("looked")
    ):
        workspace_cli.fill(sides[0], CLAUDE)


def test_yours_go_in_beside_the_agent_s(sides: Sides) -> None:
    config, here, there = sides
    (there / "made").write_text("agent")
    (here / "sub").mkdir()
    (here / "sub" / "with space").write_text("mine")
    (here / ".DS_Store").write_text("x")
    (here / ".env").write_text("SECRET=1")
    (here / "link").symlink_to("/etc/passwd")
    assert workspace_cli.push(config) == 0
    assert files(there) == {"made": "agent", "sub/with space": "mine"}
    assert not (here / "made").exists()  # not before you agree


def test_a_file_both_changed_waits_then_both_are_kept(
    sides: Sides, capsys: pytest.CaptureFixture[str]
) -> None:
    config, here, there = sides
    (here / "a").write_text("first")
    workspace_cli.push(config)
    (here / "a").write_text("mine")
    (there / "a").write_text("agent")
    assert workspace_cli.push(config) == 1
    assert "a was not copied in: the agent changed it too" in capsys.readouterr().err
    assert files(there) == {"a": "agent"}
    workspace_cli.pull(config, prune=False, yes=True)
    assert workspace_cli.push(config) == 0
    assert files(here) == files(there) == {"a": "mine", "a.agbox": "agent"}


def test_push_force_replaces_what_the_agent_changed(sides: Sides) -> None:
    config, here, there = sides
    (here / "a").write_text("mine")
    (there / "a").write_text("agent")
    assert workspace_cli.push(config, force=True) == 0
    assert files(there) == {"a": "mine"}


def test_what_you_delete_goes_there_unless_the_agent_changed_it(sides: Sides) -> None:
    config, here, there = sides
    for name in ("same", "edited"):
        (here / name).write_text("mine")
    workspace_cli.push(config)
    (there / "edited").write_text("agent")
    for name in ("same", "edited"):
        (here / name).unlink()
    workspace_cli.push(config)
    assert files(there) == {"edited": "agent"}


def test_what_the_agent_deletes_stays_here_and_goes_in_at_a_push(sides: Sides) -> None:
    config, here, there = sides
    (here / "a").write_text("mine")
    workspace_cli.push(config)
    (there / "a").unlink()
    exchange(config)
    exchange(config)
    assert files(here) == {"a": "mine"} and files(there) == {}
    workspace_cli.push(config)
    assert files(there) == {"a": "mine"}


def test_live_crosses_both_ways_and_then_rests(sides: Sides) -> None:
    config, here, there = sides
    (here / "mine").write_text("m")
    (there / "sub").mkdir()
    (there / "sub" / "run.sh").write_text("#!/bin/sh\n")
    (there / "sub" / "run.sh").chmod(0o755)
    exchange(config)
    assert files(here) == files(there) == {"mine": "m", "sub/run.sh": "#!/bin/sh\n"}
    assert not (here / "sub" / "run.sh").stat().st_mode & 0o111
    before = {p: p.stat().st_mtime_ns for p in (*here.rglob("*"), *there.rglob("*"))}
    exchange(config)
    assert before == {p: p.stat().st_mtime_ns for p in before}


def test_a_tool_s_folder_can_live_there_through_a_link(sides: Sides) -> None:
    """A tool's own folder in the clone, a link into the shared folder: its
    files come here as it works; one it deletes stays, and goes in again at
    the next start, not during the session."""
    config, here, there = sides
    clone = there.parents[1]
    (there / "tool" / "tasks").mkdir(parents=True)
    (clone / ".tool").symlink_to(f"{cfg.SHARED}/tool")
    (clone / ".tool" / "tasks" / "state.1").write_text("one")
    (clone / ".tool" / "log").write_text("1\n")
    exchange(config)
    assert files(here) == {"tool/tasks/state.1": "one", "tool/log": "1\n"}
    (clone / ".tool" / "tasks" / "state.2").write_text("two")
    (clone / ".tool" / "tasks" / "state.1").unlink()
    (clone / ".tool" / "log").write_text("1\n2\n")
    for _ in range(3):
        assert exchange(config) == []
    both = {"tool/tasks/state.2": "two", "tool/log": "1\n2\n"}
    assert files(there) == both
    assert files(here) == {**both, "tool/tasks/state.1": "one"}
    workspace_cli.fill(config, CLAUDE)
    assert (clone / ".tool").is_symlink()
    assert files(there) == {**both, "tool/tasks/state.1": "one"}


def test_live_keeps_yours_where_both_changed(sides: Sides) -> None:
    config, here, there = sides
    (here / "a").write_text("mine")
    (there / "a").write_text("agent")
    [told] = exchange(config)
    assert "yours is kept" in told
    assert files(here) == {"a": "mine", "a.agbox": "agent"}
    exchange(config)
    assert files(there) == files(here)


def test_live_never_stores_links_dotted_or_hidden_files(
    sides: Sides, capsys: pytest.CaptureFixture[str]
) -> None:
    config, here, there = sides
    (there / "link").symlink_to("/etc/passwd")
    (there / ".hidden-setting").write_text("x")
    (there / ".env").write_text("x")
    (there / ".git").mkdir()
    (there / ".git" / "config").write_text("x")
    exchange(config)
    assert list(here.iterdir()) == []
    workspace_cli.after_session(config)
    assert "changed 1 file(s) of .agbox/shared" in capsys.readouterr().err


def test_a_link_the_agent_put_in_the_way_is_not_written_through(sides: Sides) -> None:
    config, here, there = sides
    (there.parents[1] / "outside").mkdir()
    (there / "sub").symlink_to("../../outside")
    (here / "sub").mkdir()
    (here / "sub" / "a").write_text("mine")
    workspace_cli.push(config)
    assert list((there.parents[1] / "outside").iterdir()) == []


def test_a_file_the_agent_changed_meanwhile_is_left_alone(sides: Sides) -> None:
    config, here, there = sides
    (here / "a").write_text("one")
    workspace_cli.push(config)
    (here / "a").write_text("two")
    prepare = shared.prepare

    def late(clone: workspace.Clone, going: shared.Outgoing) -> dict[str, str]:
        (there / "a").write_text("agent")
        return prepare(clone, going)

    with mock.patch.object(shared, "prepare", late):
        workspace_cli.push(config)
    assert files(there) == {"a": "agent"}
    [clone] = workspace.clones(config)
    one = copied.hash_of(there / "a")
    assert copied.base(clone)[cfg.SHARED][f"{cfg.SHARED}/a"] != one


def test_live_stops_over_the_limits(sides: Sides) -> None:
    config, here, there = sides
    (there / "big").write_bytes(b"x" * 300_000)
    with (
        mock.patch.object(shared, "MAX_LIVE_BYTES", 100_000),
        pytest.raises(AgboxError, match="too much to cross by itself"),
    ):
        exchange(config)
    with (
        mock.patch.object(shared, "MAX_HERE_BYTES", 100_000),
        pytest.raises(AgboxError, match="would hold over"),
    ):
        exchange(config)
    assert list(here.iterdir()) == []


def test_the_agent_can_not_switch_hidden_off_there(sides: Sides) -> None:
    """`hidden` skips installed environments elsewhere: here the agent could
    make the folder look like one."""
    config, here, there = sides
    (here / ".env").write_text("SECRET=1")
    (here / "node_modules").mkdir()
    (here / "node_modules" / ".env").write_text("SECRET=2")
    (there / "pyvenv.cfg").write_text("home = /usr\n")
    (there / "conda-meta").mkdir()
    (there / "conda-meta" / "x").write_text("x")
    exchange(config)
    exchange(config)
    workspace_cli.push(config)
    assert (here / "pyvenv.cfg").exists()
    assert not [name for name in files(there) if name.endswith(".env")]


def test_live_makes_what_the_agent_changed_not_executable(sides: Sides) -> None:
    config, here, there = sides
    (here / "run.sh").write_text("mine")
    (here / "run.sh").chmod(0o755)
    exchange(config)
    assert (here / "run.sh").stat().st_mode & 0o111  # yours, as you made it
    (there / "run.sh").write_text("agent")
    exchange(config)
    assert files(here) == {"run.sh": "agent"}
    assert not (here / "run.sh").stat().st_mode & 0o111


def test_live_s_limit_counts_what_a_sparse_file_would_take(sides: Sides) -> None:
    config, here, there = sides
    with (there / "sparse").open("wb") as writing:
        writing.truncate(50_000_000)
    left: list[int] = []
    read = copied.read

    def looked(clone: workspace.Clone, *args: object) -> copied.Changes:
        left.append((clone.transfer / "out" / copied.ARCHIVE_FILE).stat().st_size)
        return read(clone, *args)  # type: ignore[arg-type]

    with (
        mock.patch.object(shared, "MAX_LIVE_BYTES", 100_000),
        mock.patch.object(copied, "read", looked),
        pytest.raises(AgboxError, match="too much to cross by itself"),
    ):
        exchange(config)
    assert left == [100_001]  # never written whole on this machine
    assert list(here.iterdir()) == []


def test_over_the_limit_the_session_s_end_stores_nothing_unasked(
    sides: Sides, capsys: pytest.CaptureFixture[str]
) -> None:
    config, here, there = sides
    config.live = True
    (there / "big").write_bytes(b"x" * 300_000)
    with mock.patch.object(shared, "MAX_LIVE_BYTES", 100_000):
        workspace_cli.after_session(config)
        assert list(here.iterdir()) == []
        assert "changed 1 file(s) of .agbox/shared" in capsys.readouterr().err
        workspace_cli.pull(config, prune=False, yes=True)
    assert (here / "big").stat().st_size == 300_000


def test_a_linked_shared_folder_here_is_refused(sides: Sides, tmp_path: Path) -> None:
    config, here, _ = sides
    here.rmdir()
    here.symlink_to(tmp_path)
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        workspace_cli.fill(config, CLAUDE)


def test_a_new_clone_gets_everything_again(sides: Sides, volumes: Volumes) -> None:  # noqa: F811
    config, here, there = sides
    (here / "a").write_text("mine")
    workspace_cli.push(config)
    clone_of(volumes, config, None).rename(there.parents[2] / "gone")
    workspace_cli.fill(config, CLAUDE)
    assert files(there) == {"a": "mine"}


# ---- the looking


def test_it_exchanges_once_both_sides_are_at_rest(sides: Sides) -> None:
    config, here, _ = sides
    calls: list[int] = []

    def crossed() -> list[str]:
        calls.append(1)
        return ["a line"]

    found = livefiles.Exchanger(workspace.clones(config), lambda: "id", crossed)
    with mock.patch.object(docker, "look_in", return_value="1") as theirs:
        found.look()
        assert calls == []
        found.look()
        found.look()
        assert len(calls) == 1
        theirs.return_value = "2"
        found.look()
        theirs.return_value = "3"  # still being written
        found.look()
        assert len(calls) == 1
        found.look()
        assert len(calls) == 2
        (here / "a").write_text("a")
        found.look()
        found.look()
        assert len(calls) == 3
        theirs.return_value = None  # the container is gone
        (here / "b").write_text("b")
        found.look()
        found.look()
    assert len(calls) == 3
    assert found.notes == ["a line"]


def test_the_look_changes_with_what_is_in_the_folder(tmp_path: Path) -> None:
    def look() -> str:
        return subprocess.run(
            ["sh", "-c", docker._LOOK, "sh", str(tmp_path)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout

    if subprocess.run(["stat", "-c", "%n", "/"], capture_output=True).returncode:
        pytest.skip("no GNU or busybox stat here, as the sandbox has")
    first = look()
    assert first == look()
    (tmp_path / "a").write_text("a")
    assert first != look()


def test_an_endless_answer_from_the_sandbox_is_not_read(tmp_path: Path) -> None:
    fake = tmp_path / "docker"
    fake.write_text("#!/bin/sh\nexec yes\n")
    fake.chmod(0o755)
    with mock.patch.dict("os.environ", {"PATH": f"{tmp_path}:{os.environ['PATH']}"}):
        assert docker.look_in("id", ["/x"]) is None


# ---- its setting, and .gitignore


@pytest.mark.parametrize(("value", "live"), [("live", True), ("manual", False)])
def test_the_setting(tmp_path: Path, value: str, live: bool) -> None:
    root = project(tmp_path)
    (root / cfg.OVERRIDE_NAME).write_text(f"sandbox:\n  shared: {value}\n")
    assert cfg.load(root).live is live


def test_the_setting_refuses_anything_else(tmp_path: Path) -> None:
    root = project(tmp_path)
    (root / cfg.OVERRIDE_NAME).write_text("sandbox:\n  shared: yes\n")
    with pytest.raises(cfg.ConfigError, match="must be manual or live"):
        cfg.load(root)


@pytest.mark.parametrize("entry", [".agbox", ".agbox/shared/x"])
def test_live_and_sandbox_copy_cannot_both_hold_it(tmp_path: Path, entry: str) -> None:
    root = project(tmp_path)
    text = (root / cfg.CONFIG_NAME).read_text()
    (root / cfg.CONFIG_NAME).write_text(
        text.replace("  copy: []\n", f"  copy: [{entry}]\n")
    )
    cfg.load(root)
    (root / cfg.OVERRIDE_NAME).write_text("sandbox:\n  shared: live\n")
    with pytest.raises(cfg.ConfigError, match="take one out"):
        cfg.load(root)


def test_init_adds_it_to_gitignore_once(sides: Sides) -> None:
    config = sides[0]  # the start excluded it for this repository alone
    path = config.root / ".gitignore"
    for _ in range(2):
        assert initialization.init(config.root, "claude") == 0
        assert path.read_text().splitlines().count("/.agbox/shared/") == 1


def test_init_leaves_a_gitignore_that_has_it(sides: Sides) -> None:
    config = sides[0]
    (config.root / ".gitignore").write_text(".agbox/\n")
    assert initialization.init(config.root, "claude") == 0
    assert (config.root / ".gitignore").read_text() == ".agbox/\n"
