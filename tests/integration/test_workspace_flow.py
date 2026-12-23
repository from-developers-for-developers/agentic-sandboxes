# SPDX-License-Identifier: GPL-3.0-or-later
"""The sandbox's clone with real git: what goes into the clone, what comes
out of it, and that nothing else crosses. The helper script runs here as the
current user, in place of its container."""

from __future__ import annotations

import os
import shutil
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
        **values,  # type: ignore[arg-type]
    )


def helper(config: cfg.Config | workspace.Clone, clone: Path, action: str) -> list[str]:
    where = (
        config if isinstance(config, workspace.Clone) else workspace.Clone.of(config)
    )
    clone.mkdir(exist_ok=True)
    transfer = where.transfer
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
    lines = workspace.report(where)
    (transfer / "out" / workspace.REPORT_FILE).unlink(missing_ok=True)
    return lines


def start(config: cfg.Config, clone: Path, action: str = workspace.START) -> list[str]:
    workspace.prepare_inbound(
        workspace.Clone.of(config), config.root, git=True, files=True
    )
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
    workspace.prepare_inbound(
        workspace.Clone.of(config), config.root, git=False, files=False
    )
    helper(config, clone, workspace.EXPORT)
    bundle = workspace.outbound_bundle(workspace.Clone.of(config))
    if bundle is None:  # as `agbox fetch` does
        if prune:
            workspace.drop_fetched(workspace.Clone.of(config))
        return None
    return workspace.fetch(workspace.Clone.of(config), bundle, prune)


def test_an_added_project_s_branches_come_out_under_the_sandbox_s_name(
    host: Path, tmp_path: Path
) -> None:
    billing = (tmp_path / "billing").resolve()
    billing.mkdir()
    git(billing, "init", "-q", "-b", "main")
    git(billing, "config", "user.email", "you@example.invalid")
    git(billing, "config", "user.name", "You")
    (billing / "b.txt").write_text("billing\n")
    git(billing, "add", ".")
    git(billing, "commit", "-qm", "first")
    added = workspace.Clone(settings(host), settings(billing), "billing")
    clone = tmp_path / "billing-clone"
    workspace.check_repository(added)
    workspace.prepare_inbound(added, billing, git=True, files=True)
    helper(added, clone, workspace.START)
    assert git(clone, "symbolic-ref", "--short", "HEAD") == "main"
    agent_commits(clone, "c.txt", "agent\n")

    workspace.prepare_inbound(added, billing, git=False, files=False)
    helper(added, clone, workspace.EXPORT)
    bundle = workspace.outbound_bundle(added)
    assert bundle is not None
    workspace.fetch(added, bundle, prune=False)
    # In billing's repository, under the main project's name: a sandbox of
    # billing's own fetches into agbox/, and the two never meet.
    ns = added.namespace
    assert ns.startswith("agbox-host-")
    refs = git(billing, "for-each-ref", "--format=%(refname)").splitlines()
    assert f"refs/remotes/{ns}/main" in refs
    assert not any(r.startswith("refs/remotes/agbox/") for r in refs)
    assert git(billing, "rev-parse", f"{ns}/main") == git(clone, "rev-parse", "main")
    # Its own branch untouched; nothing reached the main project's repository.
    assert git(billing, "log", "-1", "--format=%s", "main") == "first"
    assert git(host, "for-each-ref", f"refs/remotes/{ns}/") == ""
    # Pruned under its own name only.
    git(clone, "branch", "-q", "-m", "main", "renamed")
    workspace.prepare_inbound(added, billing, git=False, files=False)
    helper(added, clone, workspace.EXPORT)
    bundle = workspace.outbound_bundle(added)
    assert bundle is not None
    workspace.fetch(added, bundle, prune=True)
    refs = git(billing, "for-each-ref", "--format=%(refname)").splitlines()
    assert f"refs/remotes/{ns}/main" not in refs
    assert f"refs/remotes/{ns}/renamed" in refs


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
    workspace.prepare_inbound(workspace.Clone.of(config), tree, git=True, files=False)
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
    workspace.prepare_inbound(workspace.Clone.of(config), host, git=False, files=False)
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
        workspace.prepare_inbound(
            workspace.Clone.of(config), host, git=False, files=True
        )


def test_copy_refuses_a_path_through_a_link(host: Path, tmp_path: Path) -> None:
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "x.yml").write_text("x\n")
    (host / "conf").symlink_to(tmp_path / "elsewhere")
    config = settings(host, copy=["conf/x.yml"])
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        workspace.prepare_inbound(
            workspace.Clone.of(config), host, git=False, files=True
        )


def test_a_remote_with_a_secret_in_its_url_is_left_out(host: Path) -> None:
    git(host, "remote", "add", "leaky", "https://user:tok3n@git.example.invalid/a.git")
    inbound = workspace.prepare_inbound(
        workspace.Clone.of(settings(host)), host, git=True, files=False
    )
    assert [name for name, _ in inbound.remotes] == ["origin"]
    assert any(line.startswith("leaky:") for line in inbound.skipped)
    remotes = (workspace.transfer_dir(settings(host)) / "in" / "remotes").read_text()
    assert "tok3n" not in remotes


def test_the_folder_must_be_a_repository_with_a_commit(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(AgboxError, match="git repository"):
        workspace.check_repository(workspace.Clone.of(settings(plain)))
    git(plain, "init", "-q")
    with pytest.raises(AgboxError, match="needs a commit"):
        workspace.check_repository(workspace.Clone.of(settings(plain)))


def test_a_subfolder_of_a_repository_is_refused(host: Path) -> None:
    sub = host / "sub"
    sub.mkdir()
    with pytest.raises(AgboxError, match="inside"):
        workspace.check_repository(workspace.Clone.of(settings(sub)))


def test_what_comes_out_is_read_without_following_links(
    host: Path, tmp_path: Path
) -> None:
    config = settings(host)
    workspace.prepare_inbound(workspace.Clone.of(config), host, git=False, files=False)
    out = workspace.transfer_dir(config) / "out"
    (tmp_path / "secret").write_text("not for the report\n")
    (out / workspace.REPORT_FILE).symlink_to(tmp_path / "secret")
    with pytest.raises(AgboxError):
        workspace.report(workspace.Clone.of(config))
    (out / workspace.OUTBOUND_BUNDLE).symlink_to(tmp_path / "secret")
    with pytest.raises(AgboxError, match="not a file"):
        workspace.outbound_bundle(workspace.Clone.of(config))


def test_an_oversized_bundle_is_refused(
    host: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    agent_commits(clone, "b.txt", "agent\n")
    workspace.prepare_inbound(workspace.Clone.of(config), host, git=False, files=False)
    helper(config, clone, workspace.EXPORT)
    monkeypatch.setattr(workspace, "MAX_BUNDLE_BYTES", 10)
    with pytest.raises(AgboxError, match="push them instead"):
        workspace.outbound_bundle(workspace.Clone.of(config))


def test_prune_removes_branches_the_sandbox_dropped(host: Path, tmp_path: Path) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    git(clone, "branch", "gone")
    fetch(config, clone)
    assert "refs/remotes/agbox/gone" in git(host, "for-each-ref", "--format=%(refname)")
    git(clone, "branch", "-D", "gone")
    # Nothing of the sandbox's own is left: no bundle, every agbox/* goes.
    assert fetch(config, clone, prune=True) is None
    assert git(host, "for-each-ref", "refs/remotes/agbox") == ""
    for name in ("kept", "dropped"):
        git(clone, "switch", "-qc", name, "dev")
        agent_commits(clone, f"{name}.txt", "agent\n")
    git(clone, "switch", "-q", "dev")
    fetch(config, clone)
    git(clone, "branch", "-D", "dropped")
    fetch(config, clone, prune=True)
    refs = git(host, "for-each-ref", "--format=%(refname)", "refs/remotes/agbox")
    assert refs.split() == ["refs/remotes/agbox/kept"]


def test_the_helper_script_is_plain_sh() -> None:
    subprocess.run(["sh", "-n", str(SCRIPT)], check=True)


def test_the_paths_mounted_over_are_listed_for_the_helper(host: Path) -> None:
    (host / ".env").write_text("SECRET=1\n")
    (host / "secrets").mkdir()
    (host / "secrets" / "key.json").write_text("{}\n")
    git(host, "add", "-f", ".env", "secrets")
    git(host, "commit", "-qm", "secrets")
    # Not committed: the clone never has it, nothing is mounted over it.
    (host / "app").mkdir()
    (host / "app" / ".env").write_text("SECRET=2\n")
    (host / ".env.agbox").write_text("SECRET=local\n")
    config = settings(
        host, hidden=[".env", "secrets/"], replace={"config/.env": ".env.agbox"}
    )
    workspace.prepare_inbound(workspace.Clone.of(config), host, git=True, files=False)
    listed = (
        workspace.transfer_dir(config) / "in" / workspace.MOUNTPOINTS_FILE
    ).read_text()
    assert listed.splitlines() == [".env", "config/.env", "secrets"]


def _host_commits(host: Path, branch: str, name: str) -> str:
    git(host, "switch", "-q", branch)
    (host / name).write_text("yours\n")
    git(host, "add", name)
    git(host, "commit", "-qm", f"yours: {name}")
    git(host, "switch", "-q", "dev")
    return git(host, "rev-parse", branch)


def test_your_other_branches_are_made_in_the_clone(host: Path, tmp_path: Path) -> None:
    git(host, "branch", "main")
    git(host, "branch", "feature/bar")
    config = settings(host)
    clone = tmp_path / "clone"
    lines = start(config, clone)
    assert "made 2 of your branches in the sandbox" in lines
    assert git(clone, "symbolic-ref", "--short", "HEAD") == "dev"
    for name in ("main", "feature/bar"):
        assert git(clone, "rev-parse", name) == git(host, "rev-parse", name)
    assert git(clone, "status", "--porcelain") == ""


def test_your_other_branches_follow_yours_until_the_agent_commits_on_them(
    host: Path, tmp_path: Path
) -> None:
    git(host, "branch", "main")
    git(host, "branch", "feature/bar")
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    git(clone, "switch", "-q", "feature/bar")
    agent_commits(clone, "agent.txt", "agent\n")
    theirs = git(clone, "rev-parse", "feature/bar")
    git(clone, "switch", "-q", "dev")
    newer_main = _host_commits(host, "main", "m.txt")
    _host_commits(host, "feature/bar", "f.txt")

    lines = start(config, clone, workspace.SYNC_GIT)

    assert "brought 1 of your branches up to date" in lines
    assert git(clone, "rev-parse", "main") == newer_main
    assert git(clone, "rev-parse", "feature/bar") == theirs  # the agent's now


def test_a_branch_checked_out_in_a_worktree_of_the_clone_is_not_moved(
    host: Path, tmp_path: Path
) -> None:
    git(host, "branch", "main")
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    git(clone, "worktree", "add", "-q", str(tmp_path / "tree"), "main")
    before = git(clone, "rev-parse", "main")
    _host_commits(host, "main", "m.txt")
    start(config, clone, workspace.SYNC_GIT)
    assert git(clone, "rev-parse", "main") == before
    assert git(tmp_path / "tree", "status", "--porcelain") == ""


def test_your_own_branches_do_not_come_back_as_agbox_branches(
    host: Path, tmp_path: Path
) -> None:
    git(host, "branch", "main")
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    assert fetch(config, clone) is None
    git(clone, "switch", "-qc", "feature/foo-123")
    agent_commits(clone, "c.txt", "feature\n")
    fetch(config, clone)
    refs = git(host, "for-each-ref", "--format=%(refname)", "refs/remotes/agbox")
    assert refs.split() == ["refs/remotes/agbox/feature/foo-123"]


# ---- agbox-fetch: the clone's post-commit hook, and a fetch asked for


def _hook(clone: Path) -> Path:
    return clone / ".git" / "hooks" / "post-commit"


def test_the_clone_gets_a_hook_that_asks_for_a_fetch(
    host: Path, tmp_path: Path
) -> None:
    clone = tmp_path / "clone"
    start(settings(host), clone)
    hook = _hook(clone)
    assert "agbox-fetch --background" in hook.read_text()
    assert os.access(hook, os.X_OK)
    # It runs after a commit, and never fails one.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    asked = tmp_path / "asked"
    fake = bin_dir / "agbox-fetch"
    fake.write_text(f'#!/bin/sh\necho "$@" >>{asked}\nexit 1\n')
    fake.chmod(0o755)
    path = f"{bin_dir}{os.pathsep}{os.environ['PATH']}"
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("PATH", path)
        agent_commits(clone, "b.txt", "two\n")
    assert asked.read_text() == "--background\n"


def test_the_agents_own_hooks_are_left_alone(host: Path, tmp_path: Path) -> None:
    clone = tmp_path / "clone"
    start(settings(host), clone)
    _hook(clone).write_text("#!/bin/sh\necho mine\n")
    start(settings(host), clone, workspace.SYNC_GIT)
    assert _hook(clone).read_text() == "#!/bin/sh\necho mine\n"
    _hook(clone).unlink()
    git(clone, "config", "core.hooksPath", ".husky")
    start(settings(host), clone)
    assert not _hook(clone).exists()


def test_no_hook_is_written_through_a_link(host: Path, tmp_path: Path) -> None:
    clone = tmp_path / "clone"
    start(settings(host), clone)
    hooks = clone / ".git" / "hooks"
    shutil.rmtree(hooks)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    hooks.symlink_to(elsewhere)
    start(settings(host), clone, workspace.SYNC_GIT)
    assert list(elsewhere.iterdir()) == []


def test_a_removed_hook_comes_back(host: Path, tmp_path: Path) -> None:
    clone = tmp_path / "clone"
    start(settings(host), clone)
    _hook(clone).unlink()
    start(settings(host), clone, workspace.SYNC_GIT)
    assert _hook(clone).is_file()


def test_a_fetch_asked_for_brings_the_agents_commit_out(
    host: Path, tmp_path: Path
) -> None:
    import tempfile

    from agentic_sandboxes import sandbox_fetch, sessionrequests

    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    git(clone, "switch", "-q", "-c", "feature")
    agent_commits(clone, "b.txt", "two\n")

    def action() -> list[str]:
        told = fetch(config, clone) or ""
        return [line for line in told.splitlines() if "->" in line]

    folder = Path(tempfile.mkdtemp(prefix="agbox-", dir="/tmp"))
    server = sessionrequests.Server(sessionrequests.socket_path(folder), action)
    server.start()
    try:
        code, text = sandbox_fetch.ask(str(server.path))
    finally:
        server.stop()
        shutil.rmtree(folder, ignore_errors=True)
    assert code == 0
    assert text.startswith("ok\n")
    assert "agbox/feature" in text
    assert git(host, "log", "-1", "--format=%s", "agbox/feature") == "agent: b.txt"
    # Only agbox/* was written: your branches are as they were.
    assert git(host, "branch", "--format=%(refname:short)") == "dev"


def _patch(config: cfg.Config) -> Path:
    return workspace.transfer_dir(config) / "in" / workspace.UNCOMMITTED_PATCH


def test_your_uncommitted_work_reaches_the_agents_branch(
    host: Path, tmp_path: Path
) -> None:
    (host / "gone.txt").write_text("gone\n")
    (host / "logo.bin").write_bytes(bytes(range(256)))
    git(host, "add", ".")
    git(host, "commit", "-qm", "more")
    (host / "a.txt").write_text("staged\n")
    git(host, "add", "a.txt")
    (host / "a.txt").write_text("staged\nand not\n")
    (host / "gone.txt").unlink()
    (host / "logo.bin").write_bytes(bytes(range(255, -1, -1)) * 3)
    (host / "new").mkdir()
    (host / "new" / "notes.md").write_text("staged\n")
    (host / "new" / "blob.bin").write_bytes(b"\0\1\2\3" * 1000)
    (host / "run.sh").write_text("#!/bin/sh\n")
    (host / "run.sh").chmod(0o755)
    git(host, "add", "new", "run.sh")
    (host / "new" / "notes.md").write_text("staged\nand changed since\n")
    # Untracked: never brought in, ignored by git or not.
    (host / "draft.md").write_text("untracked\n")
    (host / "link").symlink_to("/etc/hostname")
    (host / "conf").mkdir()
    (host / "conf" / "ignored.yml").write_text("ignored\n")
    config = settings(host)
    clone = tmp_path / "clone"
    lines = start(config, clone)
    assert "dev: your uncommitted changes brought in" in lines
    assert (clone / "a.txt").read_text() == "staged\nand not\n"
    assert not (clone / "gone.txt").exists()
    assert (clone / "logo.bin").read_bytes() == bytes(range(255, -1, -1)) * 3
    assert (clone / "new" / "notes.md").read_text() == "staged\nand changed since\n"
    assert (clone / "new" / "blob.bin").read_bytes() == b"\0\1\2\3" * 1000
    assert os.access(clone / "run.sh", os.X_OK)
    assert not (clone / "draft.md").exists()
    assert not os.path.lexists(clone / "link")
    assert not (clone / "conf").exists()
    # Not committed in the clone either: the agent's branch is yours.
    assert git(clone, "rev-parse", "HEAD") == git(host, "rev-parse", "HEAD")
    # The host's own index and files are as they were.
    assert git(host, "diff", "--cached", "--name-only").split() == [
        "a.txt",
        "new/blob.bin",
        "new/notes.md",
        "run.sh",
    ]
    assert "?? draft.md" in git(host, "status", "--porcelain")
    # Nothing of it is the agent's: a fetch says nothing about it.
    workspace.prepare_inbound(workspace.Clone.of(config), host, git=False, files=False)
    lines = helper(config, clone, workspace.EXPORT)
    assert not any("uncommitted change(s)" in x for x in lines)


def test_your_newer_uncommitted_work_replaces_the_last(
    host: Path, tmp_path: Path
) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    (host / "a.txt").write_text("first try\n")
    (host / "draft.txt").write_text("draft\n")
    git(host, "add", "draft.txt")
    start(config, clone)
    assert (clone / "draft.txt").read_text() == "draft\n"
    # You committed part, threw the rest away and changed something else.
    git(host, "commit", "-qm", "yours", "--", "a.txt")
    git(host, "rm", "-qf", "draft.txt")
    (host / "b.txt").write_text("next\n")
    git(host, "add", "b.txt")
    lines = start(config, clone)
    assert "dev: brought up to date with yours" in lines
    assert "dev: your uncommitted changes brought in" in lines
    assert git(clone, "rev-parse", "HEAD") == git(host, "rev-parse", "HEAD")
    assert not (clone / "draft.txt").exists()
    assert (clone / "b.txt").read_text() == "next\n"
    # And nothing left uncommitted: the clone is clean again.
    git(host, "rm", "-qf", "b.txt")
    lines = start(config, clone)
    assert not _patch(config).exists()
    assert not any("uncommitted" in x for x in lines)
    assert git(clone, "status", "--porcelain") == ""


@pytest.mark.parametrize("staged", [True, False])
def test_hidden_and_replaced_paths_never_come_in_uncommitted(
    host: Path, tmp_path: Path, staged: bool
) -> None:
    (host / ".gitignore").write_text("")
    (host / "Secrets").mkdir()
    (host / "Secrets" / "key.pem").write_text("KEY\n")
    (host / ".ENV").write_text("SECRET=1\n")
    (host / "app").mkdir()
    (host / "app" / ".Env.local").write_text("not hidden\n")
    (host / "config").mkdir()
    (host / "config" / "DB.yml").write_text("password: 1\n")
    (host / "stand-in.yml").write_text("password: none\n")
    (host / "ok.txt").write_text("fine\n")
    git(host, "add", ".")
    if not staged:
        # Committed, then changed and left unstaged.
        git(host, "commit", "-qm", "files")
        for path in (".ENV", "Secrets/key.pem", "config/DB.yml", "ok.txt"):
            (host / path).write_text((host / path).read_text() + "2\n")
        (host / "app" / ".Env.local").write_text("not hidden\n2\n")
    config = settings(
        host,
        hidden=[".env", "secrets/"],
        replace={"config/db.yml": "stand-in.yml"},
    )
    clone = tmp_path / "clone"
    lines = start(config, clone)
    assert "dev: your uncommitted changes brought in" in lines
    patch = _patch(config).read_bytes()
    for secret in (b"KEY", b"SECRET=1", b"password: 1"):
        assert secret not in patch
    if staged:
        assert not (clone / ".ENV").exists()
        assert not (clone / "Secrets").exists()
        assert not (clone / "config" / "DB.yml").exists()
    more = "" if staged else "2\n"
    assert (clone / "ok.txt").read_text() == "fine\n" + more
    assert (clone / "app" / ".Env.local").read_text() == "not hidden\n" + more


def test_a_change_to_a_committed_hidden_file_stays_out(
    host: Path, tmp_path: Path
) -> None:
    (host / ".env").write_text("SECRET=old\n")
    git(host, "add", "-f", ".env")
    git(host, "commit", "-qm", "env")
    (host / ".env").write_text("SECRET=new\n")
    git(host, "add", "-f", ".env")
    (host / "a.txt").write_text("changed\n")
    config = settings(host, hidden=[".ENV"])
    clone = tmp_path / "clone"
    start(config, clone)
    assert b"SECRET" not in _patch(config).read_bytes()
    assert (clone / ".env").read_text() == "SECRET=old\n"
    assert (clone / "a.txt").read_text() == "changed\n"


def test_uncommitted_work_stays_out_once_the_agent_changed_the_tree(
    host: Path, tmp_path: Path
) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    (host / "a.txt").write_text("yours\n")
    start(config, clone)
    (clone / "a.txt").write_text("the agent's\n")
    (host / "b.txt").write_text("more of yours\n")
    git(host, "add", "b.txt")
    lines = start(config, clone)
    assert (
        "your uncommitted changes were not brought in: the agent has its own "
        "changes on dev"
    ) in lines
    assert (clone / "a.txt").read_text() == "the agent's\n"
    assert not (clone / "b.txt").exists()
    # Its new file counts as a change too.
    git(clone, "checkout", "-q", "--", "a.txt")
    (clone / "mine.txt").write_text("agent\n")
    lines = start(config, clone)
    assert any("the agent has its own changes on dev" in x for x in lines)
    assert (clone / "mine.txt").exists()


def test_uncommitted_work_stays_out_once_the_agent_committed(
    host: Path, tmp_path: Path
) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    agent_commits(clone, "b.txt", "agent\n")
    (host / "a.txt").write_text("yours\n")
    lines = start(config, clone)
    assert (
        "your uncommitted changes were not brought in: the agent has its own "
        "commits on dev"
    ) in lines
    assert (clone / "a.txt").read_text() == "one\n"


def test_uncommitted_work_waits_for_the_next_start_during_a_session(
    host: Path, tmp_path: Path
) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    start(config, clone)
    (host / "a.txt").write_text("yours\n")
    lines = start(config, clone, workspace.SYNC_GIT)
    assert any("come in at the sandbox's next start" in x for x in lines)
    assert (clone / "a.txt").read_text() == "one\n"


def test_nothing_uncommitted_means_no_patch(host: Path, tmp_path: Path) -> None:
    config = settings(host)
    clone = tmp_path / "clone"
    lines = start(config, clone)
    assert not _patch(config).exists()
    assert not any("uncommitted" in x for x in lines)


def test_untracked_files_never_come_in_whatever_gitignore_says(
    host: Path, tmp_path: Path
) -> None:
    # Your .gitignore stops ignoring credentials.json (a merge, say): it is
    # still untracked, so it stays out; a file you staged comes in.
    (host / ".gitignore").write_text("credentials.json\n")
    git(host, "add", ".gitignore")
    git(host, "commit", "-qm", "ignore")
    (host / "credentials.json").write_text('{"secret": "s3cr3t"}\n')
    (host / ".gitignore").write_text("")
    (host / "stray.txt").write_text("untracked\n")
    (host / "staged.txt").write_text("staged\n")
    git(host, "add", "staged.txt")
    config = settings(host)
    clone = tmp_path / "clone"
    lines = start(config, clone)
    assert "dev: your uncommitted changes brought in" in lines
    patch = _patch(config).read_bytes()
    assert b"s3cr3t" not in patch
    assert b"stray.txt" not in patch
    assert not (clone / "credentials.json").exists()
    assert not (clone / "stray.txt").exists()
    assert (clone / "staged.txt").read_text() == "staged\n"
    assert (clone / ".gitignore").read_text() == ""


def test_a_worktree_start_brings_the_worktrees_uncommitted_work(
    host: Path, tmp_path: Path
) -> None:
    tree = tmp_path / "tree"
    git(host, "worktree", "add", "-q", "-b", "feature", str(tree))
    (tree / "a.txt").write_text("in the worktree\n")
    (host / "a.txt").write_text("in the folder\n")
    config = settings(host)
    workspace.prepare_inbound(workspace.Clone.of(config), tree, git=True, files=False)
    clone = tmp_path / "clone"
    helper(config, clone, workspace.START)
    assert (clone / "a.txt").read_text() == "in the worktree\n"


def test_what_docker_makes_to_mount_over_is_not_the_agents_change(
    host: Path, tmp_path: Path
) -> None:
    (host / ".gitignore").write_text("stand-in.yml\n")
    (host / "stand-in.yml").write_text("password: none\n")
    git(host, "add", ".gitignore")
    git(host, "commit", "-qm", "ignore")
    config = settings(host, replace={"config/db.yml": "stand-in.yml"})
    clone = tmp_path / "clone"
    (host / "a.txt").write_text("yours\n")
    start(config, clone)
    # The sandbox's start: Docker makes the path it mounts the stand-in at.
    (clone / "config").mkdir()
    (clone / "config" / "db.yml").write_text("")
    (host / "a.txt").write_text("yours, later\n")
    lines = start(config, clone)
    assert "dev: your uncommitted changes brought in" in lines
    assert (clone / "a.txt").read_text() == "yours, later\n"
    assert (clone / "config" / "db.yml").exists()


@pytest.mark.parametrize("key", ["filter.agent.clean", "filter.agent.smudge"])
def test_a_filter_the_agent_set_never_runs_in_the_helper(
    host: Path, tmp_path: Path, key: str
) -> None:
    """The clone's config is the agent's: a filter it names would run at the
    next start, out of the sandbox, with the helper's way to this machine."""
    clone = tmp_path / "clone"
    start(settings(host), clone)
    ran = tmp_path / "ran"
    git(clone, "config", key, f"touch {ran}; cat")
    (clone / ".gitattributes").write_text("* filter=agent\n")
    git(clone, "add", "-f", ".gitattributes")  # set up as the agent would
    ran.unlink(missing_ok=True)  # the agent's own git ran it: that's fine
    (host / "a.txt").write_text("two\n")  # uncommitted: brought in at start
    start(settings(host), clone)
    assert not ran.exists()


def test_a_driver_name_git_c_cannot_carry_stops_the_helper(
    host: Path, tmp_path: Path
) -> None:
    clone = tmp_path / "clone"
    start(settings(host), clone)
    git(clone, "config", "filter.a=b.clean", "cat")
    with pytest.raises(subprocess.CalledProcessError):
        start(settings(host), clone)
