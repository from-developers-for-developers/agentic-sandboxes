# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox git` on real repositories, and your commits sent in while a session
runs."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import agentwork, hostwatch, tui, workspace
from agentic_sandboxes import config as cfg
from agentic_sandboxes.cli import gitview
from agentic_sandboxes.errors import AgboxError
from tests.integration.test_workspace_flow import git, helper, host, settings, start

__all__ = ["host"]  # a fixture


def agents(root: Path, name: str, subject: str, base: str = "dev") -> str:
    """A commit of the agent's on agbox/`name`, as a fetch leaves it."""
    tree = git(root, "rev-parse", f"{base}^{{tree}}")
    commit = git(root, "commit-tree", tree, "-p", base, "-m", subject)
    git(root, "update-ref", f"refs/remotes/agbox/{name}", commit)
    return commit


def listed(config: cfg.Config) -> dict[str, agentwork.Branch]:
    found = agentwork.branches(workspace.Clone.of(config))
    return {branch.name: branch for branch in found}


def view(config: cfg.Config) -> gitview.View:
    made = gitview.View(config, tui.Terminal())
    made.load()
    return made


def test_the_lists_compare_with_your_branches(host: Path) -> None:
    first = git(host, "rev-parse", "dev")
    agents(host, "dev", "agent: more")
    new = agents(host, "feature/x", "agent: x")
    git(host, "branch", "taken", agents(host, "taken", "agent: taken"))
    git(host, "branch", "both", first)
    git(host, "switch", "-q", "both")
    git(host, "commit", "-q", "--allow-empty", "-m", "mine")
    agents(host, "both", "agent: both")
    found = listed(settings(host))
    assert {name: b.state for name, b in found.items()} == {
        "dev": agentwork.AHEAD,
        "feature/x": agentwork.NEW,
        "taken": agentwork.SAME,
        "both": agentwork.DIVERGED,
    }
    assert found["feature/x"].commit == new and found["dev"].ahead == 1
    commits = agentwork.commits(workspace.Clone.of(settings(host)))
    # Not the one your branch has.
    assert {(c.branch, c.subject) for c in commits} == {
        ("dev", "agent: more"),
        ("feature/x", "agent: x"),
        ("both", "agent: both"),
    }


def test_taking_makes_or_forwards_your_branch(host: Path) -> None:
    commit = agents(host, "feature/x", "x")
    agentwork.take(listed(settings(host))["feature/x"])
    assert git(host, "rev-parse", "feature/x") == commit
    assert git(host, "symbolic-ref", "--short", "HEAD") == "dev"  # where you were
    newer = agents(host, "feature/x", "x2", base="feature/x")
    agentwork.take(listed(settings(host))["feature/x"])
    assert git(host, "rev-parse", "feature/x") == newer


def with_file(root: Path, name: str, path: str) -> str:
    """The agent's commit on agbox/`name` that adds the file `path`."""
    git(root, "switch", "-q", "--detach", "dev")
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text("#!/bin/sh\ntouch hook-ran\n")
    (root / path).chmod(0o755)
    git(root, "add", path)
    git(root, "commit", "-qm", f"agent: {path}")
    commit = git(root, "rev-parse", "HEAD")
    git(root, "update-ref", f"refs/remotes/agbox/{name}", commit)
    git(root, "switch", "-q", "dev")
    return commit


def test_the_branch_checked_out_moves_with_its_files(host: Path) -> None:
    commit = with_file(host, "dev", "new.txt")
    assert not (host / "new.txt").exists()
    agentwork.take(listed(settings(host))["dev"])
    assert git(host, "rev-parse", "dev") == commit
    assert (host / "new.txt").exists() and not git(host, "status", "--porcelain")


def test_your_own_commits_and_changes_are_never_lost(host: Path) -> None:
    with_file(host, "dev", "new.txt")
    before = git(host, "rev-parse", "dev")
    (host / "new.txt").write_text("mine\n")
    branch = listed(settings(host))["dev"]
    for action in (agentwork.take, lambda b: agentwork.checkout(b, host)):
        with pytest.raises(AgboxError, match="not "):
            action(branch)
    assert (host / "new.txt").read_text() == "mine\n"
    assert git(host, "rev-parse", "dev") == before
    git(host, "commit", "-q", "--allow-empty", "-m", "mine")
    mine = git(host, "rev-parse", "dev")
    with pytest.raises(AgboxError, match="both committed"):
        agentwork.take(listed(settings(host))["dev"])
    assert git(host, "rev-parse", "dev") == mine


def test_a_file_git_ignores_is_not_written_over(host: Path) -> None:
    with_file(host, "dev", "kept/local.conf")
    (host / ".git/info/exclude").write_text("kept/\n")
    (host / "kept").mkdir()
    (host / "kept/local.conf").write_text("mine\n")
    branch = listed(settings(host))["dev"]
    for action in (agentwork.take, lambda b: agentwork.checkout(b, host)):
        with pytest.raises(AgboxError, match="overwritten"):
            action(branch)
    assert (host / "kept/local.conf").read_text() == "mine\n"


def test_checking_out_runs_no_hook_the_branch_brings(host: Path) -> None:
    git(host, "config", "core.hooksPath", ".hooks")
    commit = with_file(host, "x", ".hooks/post-checkout")
    (host / "hook-ran").unlink(missing_ok=True)
    said = agentwork.checkout(listed(settings(host))["x"], host)
    assert git(host, "rev-parse", "HEAD") == commit and "agbox/x" in said
    assert (host / ".hooks/post-checkout").exists()
    assert not (host / "hook-ran").exists()


def test_what_was_shown_is_what_is_taken(host: Path) -> None:
    shown = agents(host, "x", "shown")
    branch = listed(settings(host))["x"]
    agents(host, "x", "since")
    agentwork.take(branch)
    assert git(host, "rev-parse", "x") == shown


@pytest.mark.parametrize("name", ["HEAD", "DEV"])
def test_a_name_that_would_confuse_yours_is_refused(host: Path, name: str) -> None:
    agents(host, name, "x")
    before = git(host, "for-each-ref", "refs/heads")
    with pytest.raises(AgboxError, match="not taken"):
        agentwork.take(listed(settings(host))[name])
    assert git(host, "for-each-ref", "refs/heads") == before


def test_a_worktree_is_where_it_checks_out(host: Path, tmp_path: Path) -> None:
    commit = agents(host, "x", "x")
    tree = tmp_path / "tree"
    git(host, "worktree", "add", "-q", "-b", "other", str(tree))
    agentwork.checkout(listed(settings(host))["x"], tree)
    assert git(tree, "rev-parse", "HEAD") == commit
    assert git(host, "symbolic-ref", "--short", "HEAD") == "dev"


# ---- the screen


def test_keys_move_switch_and_act(host: Path) -> None:
    for name in ("a", "b", "c"):
        agents(host, name, f"agent: {name}")
    shown = view(settings(host))
    names = [b.name for b in shown.branches]
    assert shown.tab == gitview.BRANCHES
    shown.press("up", 5)
    assert shown.cursor[0] == 0
    shown.press("down", 5)
    shown.press("t", 5)
    assert git(host, "rev-parse", names[1])
    assert shown.done and not shown.failed
    assert shown.branches[shown.cursor[0]].name == names[1]
    shown.press("tab", 5)
    assert shown.tab == gitview.COMMITS and len(shown.commits) == 2
    shown.press("t", 5)  # for branches alone
    shown.press("end", 5)
    assert shown.cursor[1] == 1 and len(shown.done) == 1


@pytest.mark.parametrize(("columns", "rows"), [(20, 5), (60, 12), (200, 50)])
def test_the_screen_fits_and_obeys_nothing_the_agent_wrote(
    host: Path, columns: int, rows: int
) -> None:
    for number in range(20):
        agents(host, f"漢字/{'long-' * 12}{number}", "red\x1b[31m \x9b2J 漢字 " * 9)
    shown = view(settings(host))
    for _ in (gitview.BRANCHES, gitview.COMMITS):
        shown.press("end", 5)
        lines = shown.lines(columns, rows)
        assert len(lines) <= rows
        assert all(tui.width(line) <= columns for line in lines)
        assert not any("\x1b" in line or "\x9b" in line for line in lines)
        assert any("❯" in line for line in lines)
        shown.press("tab", 5)


def test_it_shows_what_is_here_when_it_cant_fetch(
    host: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    agents(host, "x", "agent: x")
    with mock.patch.object(
        gitview.workspace_cli, "fetch_for_session", side_effect=AgboxError("no Docker")
    ):
        assert gitview.show(settings(host), terminal=False) == 0
    out = capsys.readouterr().out
    assert "Branches: 1" in out and "agent: x" in out and "no Docker" in out


def test_the_screen_is_given_back(
    host: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    agents(host, "x", "agent: x")
    keys = iter([None, "t", "q"])
    with (
        mock.patch.object(gitview.workspace_cli, "fetch_for_session"),
        mock.patch.object(tui, "_read_key", lambda wait: next(keys)),
    ):
        assert gitview.show(settings(host), terminal=True) == 0
    out = capsys.readouterr().out
    left = out.split("\x1b[?1049l")[1]
    assert "made your branch x" in left


# ---- your commits, while a session runs


def test_new_commits_go_in_and_the_checkout_stays(host: Path, tmp_path: Path) -> None:
    config, clone = settings(host), tmp_path / "clone"
    where = workspace.Clone.of(config)
    start(config, clone)
    inbound = workspace.prepare_inbound(where, host, git=True, files=False)
    workspace.remember_sent(where, inbound)
    sent = []

    def send(clones: list[workspace.Clone]) -> None:
        sent.append(clones)
        found = workspace.prepare_inbound(where, host, git=True, files=False)
        helper(config, clone, workspace.SYNC_GIT)
        workspace.remember_sent(where, found)

    watcher = hostwatch.Watcher([where], send)
    watcher.look()
    assert not sent  # the start sent it all
    before = git(clone, "rev-parse", "HEAD")
    git(host, "commit", "-q", "--allow-empty", "-m", "mine")
    git(host, "branch", "other")
    watcher.look()
    watcher.look()
    assert len(sent) == 1
    assert git(clone, "rev-parse", "host/dev") == git(host, "rev-parse", "dev")
    assert git(clone, "rev-parse", "other") == git(host, "rev-parse", "other")
    assert git(clone, "rev-parse", "HEAD") == before
    git(host, "branch", "-D", "other")
    watcher.look()
    gone = ["git", "-C", str(clone), "rev-parse", "--verify", "-q", "host/other"]
    assert subprocess.run(gone, check=False, capture_output=True).returncode


def test_a_send_that_fails_is_tried_again_and_told(host: Path) -> None:
    tries = []

    def send(clones: list[workspace.Clone]) -> None:
        tries.append(clones)
        raise AgboxError("no Docker")

    watcher = hostwatch.Watcher([workspace.Clone.of(settings(host))], send, poll=0.01)
    with mock.patch.object(watcher._stopping, "wait", side_effect=[False] * 3 + [True]):
        watcher.start()
        watcher._thread.join()
    assert len(tries) == 3
    assert watcher.problem == "no Docker"
