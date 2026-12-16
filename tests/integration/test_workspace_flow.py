# SPDX-License-Identifier: GPL-3.0-or-later
"""An isolated workspace with real git: what goes into the clone, what comes
out of it, and that nothing else crosses. The helper script runs here as the
current user, in place of its container."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import generate, workspace
from agentic_sandboxes.errors import AgboxError

SCRIPT = Path(generate.__file__).with_name("assets") / "workspace.sh"


def git(where: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(where), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def host(tmp_path: Path) -> Path:
    root = (tmp_path / "host").resolve()
    root.mkdir()
    git(root, "init", "-q", "-b", "dev")
    git(root, "config", "user.email", "you@example.invalid")
    git(root, "config", "user.name", "You")
    (root / "a.txt").write_text("one\n")
    (root / ".gitignore").write_text("conf/\n.env\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "first")
    git(root, "remote", "add", "origin", "git@git.example.invalid:team/app.git")
    return root


def settings(root: Path, **values: object) -> cfg.Config:
    return cfg.Config(
        root=root,
        agents=["claude"],
        default_agent="claude",
        workspace="isolated",
        **values,  # type: ignore[arg-type]
    )


def helper(config: cfg.Config, clone: Path, action: str) -> list[str]:
    clone.mkdir(exist_ok=True)
    transfer = workspace.transfer_dir(config)
    environment = {
        **os.environ,
        "AGBOX_WORKSPACE": str(clone),
        "AGBOX_WORKSPACE_IN": str(transfer / "in"),
        "AGBOX_WORKSPACE_OUT": str(transfer / "out"),
        "GIT_AUTHOR_NAME": "Agent",
        "GIT_AUTHOR_EMAIL": "agent@example.invalid",
        "GIT_COMMITTER_NAME": "Agent",
        "GIT_COMMITTER_EMAIL": "agent@example.invalid",
    }
    subprocess.run(["sh", str(SCRIPT), action], check=True, env=environment)
    lines = workspace.report(config)
    (transfer / "out" / workspace.REPORT_FILE).unlink(missing_ok=True)
    return lines


def start(config: cfg.Config, clone: Path, action: str = workspace.START) -> list[str]:
    workspace.prepare_inbound(config, config.root, git=True, files=True)
    return helper(config, clone, action)


def agent_commits(clone: Path, name: str, text: str) -> None:
    (clone / name).write_text(text)
    subprocess.run(["git", "-C", str(clone), "add", name], check=True, env=_agent_env())
    subprocess.run(
        ["git", "-C", str(clone), "commit", "-qm", f"agent: {name}"],
        check=True,
        env=_agent_env(),
    )


def _agent_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Agent",
        "GIT_AUTHOR_EMAIL": "agent@example.invalid",
        "GIT_COMMITTER_NAME": "Agent",
        "GIT_COMMITTER_EMAIL": "agent@example.invalid",
    }


def fetch(config: cfg.Config, clone: Path, prune: bool = False) -> str | None:
    workspace.prepare_inbound(config, config.root, git=False, files=False)
    helper(config, clone, workspace.EXPORT)
    bundle = workspace.outbound_bundle(config)
    return None if bundle is None else workspace.fetch(config, bundle, prune)


def test_the_clone_starts_on_your_branch_with_your_remotes(
    host: Path, tmp_path: Path
) -> None:
    clone = tmp_path / "clone"
    lines = start(settings(host), clone)
    assert "made the sandbox's clone of your repository" in lines
    assert git(clone, "symbolic-ref", "--short", "HEAD") == "dev"
    assert (clone / "a.txt").read_text() == "one\n"
    assert git(clone, "status", "--porcelain") == ""
    assert git(clone, "remote", "get-url", "origin") == git(
        host, "remote", "get-url", "origin"
    )
    assert git(clone, "rev-parse", "host/dev") == git(host, "rev-parse", "dev")


def test_a_worktree_start_follows_the_worktrees_branch(
    host: Path, tmp_path: Path
) -> None:
    tree = tmp_path / "tree"
    git(host, "worktree", "add", "-q", "-b", "feature/foo-123", str(tree))
    config = settings(host)
    workspace.prepare_inbound(config, tree, git=True, files=False)
    clone = tmp_path / "clone"
    helper(config, clone, workspace.START)
    assert git(clone, "symbolic-ref", "--short", "HEAD") == "feature/foo-123"


def test_only_the_agents_branches_come_out_as_agbox_branches(
    host: Path, tmp_path: Path
) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    agent_commits(clone, "b.txt", "agent\n")
    git(clone, "switch", "-qc", "feature/foo-123")
    agent_commits(clone, "c.txt", "feature\n")
    git(clone, "tag", "v9.9.9")
    # What would run on this machine if anything but commits crossed.
    hook = clone / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\necho planted\n")
    hook.chmod(0o755)
    git(clone, "config", "core.fsmonitor", "echo planted")
    yours = git(host, "rev-parse", "dev")

    told = fetch(config, clone)

    assert told is not None
    assert "agbox/feature/foo-123" in told
    refs = git(host, "for-each-ref", "--format=%(refname)").split()
    assert "refs/remotes/agbox/dev" in refs
    assert "refs/remotes/agbox/feature/foo-123" in refs
    assert git(host, "rev-parse", "dev") == yours  # your branch untouched
    assert "refs/tags/v9.9.9" not in refs


def test_nothing_but_commits_crosses(host: Path, tmp_path: Path) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    hook = clone / ".git" / "hooks" / "post-checkout"
    hook.write_text("#!/bin/sh\necho planted\n")
    hook.chmod(0o755)
    git(clone, "config", "core.fsmonitor", "echo planted")
    (clone / "loose.txt").write_text("not committed\n")
    agent_commits(clone, "b.txt", "agent\n")
    fetch(config, clone)
    hooks = [p.name for p in (host / ".git" / "hooks").iterdir()]
    assert not [h for h in hooks if not h.endswith(".sample")]
    found = subprocess.run(
        ["git", "-C", str(host), "config", "--get", "core.fsmonitor"],
        capture_output=True,
        text=True,
    )
    assert found.returncode == 1
    assert not (host / "loose.txt").exists()
    assert not (host / "b.txt").exists()  # not checked out until you do


def test_uncommitted_work_is_reported_not_fetched(host: Path, tmp_path: Path) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    (clone / "a.txt").write_text("changed\n")
    workspace.prepare_inbound(config, host, git=False, files=False)
    lines = helper(config, clone, workspace.EXPORT)
    assert any("uncommitted change(s) on dev stay in the sandbox" in x for x in lines)


def test_your_new_commits_fast_forward_the_agents_clean_branch(
    host: Path, tmp_path: Path
) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    (host / "b.txt").write_text("yours\n")
    git(host, "add", "b.txt")
    git(host, "commit", "-qm", "yours")
    lines = start(config, clone)
    assert "dev: brought up to date with yours" in lines
    assert git(clone, "rev-parse", "HEAD") == git(host, "rev-parse", "dev")


def test_diverged_branches_are_left_for_the_agent(host: Path, tmp_path: Path) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    agent_commits(clone, "b.txt", "agent\n")
    theirs = git(clone, "rev-parse", "HEAD")
    (host / "c.txt").write_text("yours\n")
    git(host, "add", "c.txt")
    git(host, "commit", "-qm", "yours")
    lines = start(config, clone)
    assert any("you and the agent both committed" in x for x in lines)
    assert git(clone, "rev-parse", "HEAD") == theirs
    assert git(clone, "rev-parse", "host/dev") == git(host, "rev-parse", "dev")


def test_a_running_session_keeps_its_checkout(host: Path, tmp_path: Path) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    before = git(clone, "rev-parse", "HEAD")
    (host / "b.txt").write_text("yours\n")
    git(host, "add", "b.txt")
    git(host, "commit", "-qm", "yours")
    lines = start(config, clone, workspace.SYNC_GIT)
    assert git(clone, "rev-parse", "HEAD") == before
    assert any("your newer commits are at host/dev" in x for x in lines)
    git(host, "switch", "-qc", "other")
    start(config, clone, workspace.SYNC_GIT)
    assert git(clone, "symbolic-ref", "--short", "HEAD") == "dev"
    assert git(clone, "rev-parse", "other") == git(host, "rev-parse", "other")


def test_uncommitted_work_keeps_the_agent_on_its_branch(
    host: Path, tmp_path: Path
) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    (clone / "a.txt").write_text("wip\n")
    git(host, "switch", "-qc", "other")
    lines = start(config, clone)
    assert git(clone, "symbolic-ref", "--short", "HEAD") == "dev"
    assert any("stayed on dev: it has uncommitted changes" in x for x in lines)


def test_copy_brings_untracked_files_but_never_hidden_ones_or_links(
    host: Path, tmp_path: Path
) -> None:
    (host / "conf").mkdir()
    (host / "conf" / "local.yml").write_text("local: 1\n")
    (host / "conf" / ".env").write_text("SECRET=1\n")
    (host / "conf" / "link").symlink_to("/etc/hostname")
    config = settings(host, copy=["conf"], hidden=[".env"])
    clone = tmp_path / "clone"
    lines = start(config, clone)
    assert (clone / "conf" / "local.yml").read_text() == "local: 1\n"
    assert not (clone / "conf" / ".env").exists()
    assert not (clone / "conf" / "link").exists()
    assert any("copied 1 sandbox.copy" in x for x in lines)
    # Copied anew each time: what the agent changed there is replaced.
    (clone / "conf" / "local.yml").write_text("agent's\n")
    start(config, clone, workspace.SYNC_FILES)
    assert (clone / "conf" / "local.yml").read_text() == "local: 1\n"


def test_copy_refuses_a_hidden_entry(host: Path) -> None:
    (host / ".env").write_text("SECRET=1\n")
    config = settings(host, copy=[".env"], hidden=[".env"])
    with pytest.raises(cfg.ConfigError, match="hidden from the agent"):
        workspace.prepare_inbound(config, host, git=False, files=True)


def test_copy_refuses_a_path_through_a_link(host: Path, tmp_path: Path) -> None:
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "x.yml").write_text("x\n")
    (host / "conf").symlink_to(tmp_path / "elsewhere")
    config = settings(host, copy=["conf/x.yml"])
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        workspace.prepare_inbound(config, host, git=False, files=True)


def test_a_remote_with_a_secret_in_its_url_is_left_out(host: Path) -> None:
    git(host, "remote", "add", "leaky", "https://user:tok3n@git.example.invalid/a.git")
    inbound = workspace.prepare_inbound(settings(host), host, git=True, files=False)
    assert [name for name, _ in inbound.remotes] == ["origin"]
    assert any(line.startswith("leaky:") for line in inbound.skipped)
    remotes = (workspace.transfer_dir(settings(host)) / "in" / "remotes").read_text()
    assert "tok3n" not in remotes


def test_the_folder_must_be_a_repository_with_a_commit(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(AgboxError, match="git repository"):
        workspace.check_repository(settings(plain))
    git(plain, "init", "-q")
    with pytest.raises(AgboxError, match="needs a commit"):
        workspace.check_repository(settings(plain))


def test_a_subfolder_of_a_repository_is_refused(host: Path) -> None:
    sub = host / "sub"
    sub.mkdir()
    with pytest.raises(AgboxError, match="inside"):
        workspace.check_repository(settings(sub))


def test_what_comes_out_is_read_without_following_links(
    host: Path, tmp_path: Path
) -> None:
    config = settings(host)
    workspace.prepare_inbound(config, host, git=False, files=False)
    out = workspace.transfer_dir(config) / "out"
    (tmp_path / "secret").write_text("not for the report\n")
    (out / workspace.REPORT_FILE).symlink_to(tmp_path / "secret")
    with pytest.raises(AgboxError):
        workspace.report(config)
    (out / workspace.OUTBOUND_BUNDLE).symlink_to(tmp_path / "secret")
    with pytest.raises(AgboxError, match="not a file"):
        workspace.outbound_bundle(config)


def test_an_oversized_bundle_is_refused(
    host: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    workspace.prepare_inbound(config, host, git=False, files=False)
    helper(config, clone, workspace.EXPORT)
    monkeypatch.setattr(workspace, "MAX_BUNDLE_BYTES", 10)
    with pytest.raises(AgboxError, match="push them instead"):
        workspace.outbound_bundle(config)


def test_prune_removes_branches_the_sandbox_dropped(host: Path, tmp_path: Path) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    git(clone, "branch", "gone")
    fetch(config, clone)
    assert "refs/remotes/agbox/gone" in git(host, "for-each-ref", "--format=%(refname)")
    git(clone, "branch", "-D", "gone")
    fetch(config, clone, prune=True)
    assert "refs/remotes/agbox/gone" not in git(
        host, "for-each-ref", "--format=%(refname)"
    )


def test_the_helper_script_is_plain_sh() -> None:
    subprocess.run(["sh", "-n", str(SCRIPT)], check=True)


def test_the_paths_mounted_over_are_listed_for_the_helper(host: Path) -> None:
    (host / ".env").write_text("SECRET=1\n")
    (host / "secrets").mkdir()
    (host / "secrets" / "key.json").write_text("{}\n")
    (host / ".env.agbox").write_text("SECRET=local\n")
    config = settings(
        host, hidden=[".env", "secrets/"], replace={"config/.env": ".env.agbox"}
    )
    workspace.prepare_inbound(config, host, git=True, files=False)
    listed = (
        workspace.transfer_dir(config) / "in" / workspace.MOUNTPOINTS_FILE
    ).read_text()
    assert listed.splitlines() == [".env", "config/.env", "secrets"]
