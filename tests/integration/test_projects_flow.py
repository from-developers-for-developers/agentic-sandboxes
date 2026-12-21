# SPDX-License-Identifier: GPL-3.0-or-later
"""Added projects in an isolated workspace, end to end with real git: the
start, `agbox sync` and `agbox fetch` as the command line runs them, over
every clone. Docker is the one thing stood in for: each volume is a folder
here, and the helper script runs on it as the current user, as
test_workspace_flow.py runs it."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import docker, workspace
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.cli import workspace as workspace_cli
from agentic_sandboxes.errors import AgboxError
from tests.helpers import edit_config, project

CLAUDE = AGENTS["claude"]
AGENT = {
    "GIT_AUTHOR_NAME": "Agent",
    "GIT_AUTHOR_EMAIL": "agent@example.invalid",
    "GIT_COMMITTER_NAME": "Agent",
    "GIT_COMMITTER_EMAIL": "agent@example.invalid",
}


def git(where: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(where), *args],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, **AGENT},
    ).stdout.strip()


def refs(where: Path) -> list[str]:
    return git(where, "for-each-ref", "--format=%(refname)").splitlines()


def commit(where: Path, name: str, text: str) -> None:
    (where / name).parent.mkdir(parents=True, exist_ok=True)
    (where / name).write_text(text)
    git(where, "add", name)
    git(where, "commit", "-qm", f"{name}")


def repository(folder: Path, branch: str = "main") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    git(folder, "init", "-q", "-b", branch)
    commit(folder, "README", f"{folder.name}\n")
    return folder.resolve()


class Volumes:
    """Docker's volumes, as folders; the helper run on them here."""

    def __init__(self, where: Path) -> None:
        self.where = where
        self.running = False

    def path(self, name: str) -> Path:
        return self.where / name

    def exists(self, name: str) -> bool:
        return self.path(name).is_dir()

    def run_helper(self, args: list[str], quiet: bool = False) -> tuple[int, str]:
        mounts = [args[i + 1] for i, a in enumerate(args) if a == "--mount"]
        fields = [
            dict(p.split("=", 1) for p in m.split(",") if "=" in p) for m in mounts
        ]
        [volume] = [f for f in fields if f["type"] == "volume"]
        binds = {f["target"]: f["source"] for f in fields if f["type"] == "bind"}
        clone = self.path(volume["source"])
        clone.mkdir(parents=True, exist_ok=True)
        result = subprocess.run(
            ["sh", binds[workspace.HELPER_SCRIPT], args[-1]],
            env={
                **os.environ,
                **AGENT,
                "AGBOX_WORKSPACE": str(clone),
                "AGBOX_WORKSPACE_IN": binds[workspace.HELPER_IN],
                "AGBOX_WORKSPACE_OUT": binds[workspace.HELPER_OUT],
            },
            capture_output=True,
            text=True,
            check=False,
        )
        return result.returncode, (result.stdout + result.stderr).strip()


@pytest.fixture
def volumes(tmp_path: Path) -> Iterator[Volumes]:
    found = Volumes(tmp_path / "volumes")
    with (
        mock.patch.object(docker, "run_helper", found.run_helper),
        mock.patch.object(docker, "volume_exists", found.exists),
        mock.patch.object(docker, "image_exists", return_value=True),
        mock.patch.object(docker, "require_docker"),
        mock.patch.object(
            docker,
            "running_containers",
            side_effect=lambda *_: [("id", "x")] if found.running else [],
        ),
        mock.patch.object(workspace_cli, "started_in", None),
    ):
        yield found


def sandbox(where: Path, *projects: str) -> cfg.Config:
    """A main project `shop` in `where`, isolated, adding `projects`."""
    where.mkdir(parents=True, exist_ok=True)
    root = project(where, "shop")
    edit_config(root, "workspace: shared", "workspace: isolated")
    if projects:
        entries = "".join(f"    - {entry}\n" for entry in projects)
        edit_config(root, "  projects: []\n", "  projects:\n" + entries)
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-qm", "settings")
    return cfg.load(root)


def clone_of(volumes: Volumes, config: cfg.Config, name: str | None) -> Path:
    [found] = [c for c in workspace.clones(config) if c.name == name]
    return volumes.path(found.volume)


def test_each_project_is_cloned_and_its_commits_come_home(
    tmp_path: Path, volumes: Volumes
) -> None:
    billing = repository(tmp_path / "billing")
    config = sandbox(tmp_path, "path: ../billing")
    workspace_cli.fill(config, CLAUDE)
    main, added = clone_of(volumes, config, None), clone_of(volumes, config, "billing")
    assert (added / "README").read_text() == "billing\n"
    assert git(added, "symbolic-ref", "--short", "HEAD") == "main"
    # The hook that asks for a fetch at each commit: in every clone.
    assert (added / ".git" / "hooks" / "post-commit").is_file()

    for clone in (main, added):
        git(clone, "switch", "-q", "-c", "feature/x")
        commit(clone, "work.txt", f"agent in {clone.name}\n")
    lines: list[str] = []
    assert workspace_cli.fetch(config, prune=False, say=lines.append) == 0

    namespace = workspace.clones(config)[1].namespace
    assert "refs/remotes/agbox/feature/x" in refs(config.root)
    assert f"refs/remotes/{namespace}/feature/x" in refs(billing)
    # Each repository gets its own clone's branches, under its own prefix.
    assert not any(namespace in r for r in refs(config.root))
    assert not any(r.startswith("refs/remotes/agbox/") for r in refs(billing))
    assert git(billing, "show", f"{namespace}/feature/x:work.txt") == (
        f"agent in {added.name}"
    )
    # Nothing checked out or changed in your folders.
    assert git(billing, "status", "--porcelain") == ""
    assert not (billing / "work.txt").exists()
    assert any(line.startswith("billing: ") for line in lines)


def test_sync_brings_each_project_s_new_commits_in(
    tmp_path: Path, volumes: Volumes
) -> None:
    billing = repository(tmp_path / "billing")
    config = sandbox(tmp_path, "path: ../billing")
    workspace_cli.fill(config, CLAUDE)
    commit(billing, "new.txt", "yours\n")
    assert workspace_cli.sync(config, "git") == 0
    added = clone_of(volumes, config, "billing")
    assert (added / "new.txt").read_text() == "yours\n"
    # While a session runs, its checkout stays; yours waits at host/<branch>.
    volumes.running = True
    commit(billing, "newer.txt", "yours\n")
    workspace_cli.sync(config, "git")
    assert not (added / "newer.txt").exists()
    assert git(added, "rev-parse", "host/main") == git(billing, "rev-parse", "main")


def test_its_own_copy_entries_go_into_its_clone(
    tmp_path: Path, volumes: Volumes
) -> None:
    billing = repository(tmp_path / "billing")
    (billing / cfg.CONFIG_NAME).write_text(
        "agent:\n  use: [claude]\nsandbox:\n  copy: [conf/local.yml]\n"
    )
    (billing / "conf").mkdir()
    (billing / "conf" / "local.yml").write_text("db: billing-db\n")
    config = sandbox(tmp_path, "path: ../billing")
    workspace_cli.fill(config, CLAUDE)
    added = clone_of(volumes, config, "billing")
    assert (added / "conf" / "local.yml").read_text() == "db: billing-db\n"


def test_a_clone_follows_its_folder_not_its_name(
    tmp_path: Path, volumes: Volumes
) -> None:
    repository(tmp_path / "billing")
    payments = repository(tmp_path / "payments")
    config = sandbox(tmp_path, "path: ../billing")
    workspace_cli.fill(config, CLAUDE)
    first = clone_of(volumes, config, "billing")
    commit(first, "secret.txt", "billing's own\n")

    # Renamed: the same clone, its work kept.
    settings = config.root / cfg.CONFIG_NAME
    settings.write_text(
        settings.read_text().replace(
            "- path: ../billing", "- {path: ../billing, name: bills}"
        )
    )
    renamed = cfg.load(config.root)
    workspace_cli.fill(renamed, CLAUDE)
    assert clone_of(volumes, renamed, "bills") == first

    # The name pointed at another folder: a clone of its own; billing's work
    # never reaches payments.
    settings.write_text(
        settings.read_text().replace("path: ../billing", "path: ../payments")
    )
    moved = cfg.load(config.root)
    workspace_cli.fill(moved, CLAUDE)
    assert clone_of(volumes, moved, "bills") != first
    workspace_cli.fetch(moved, prune=False, say=lambda _: None)
    assert not any("secret" in r for r in refs(payments))
    assert git(payments, "log", "--all", "--format=%s").splitlines() == ["README"]


def test_a_project_added_since_the_start_waits_for_the_next(
    tmp_path: Path, volumes: Volumes
) -> None:
    repository(tmp_path / "billing")
    config = sandbox(tmp_path)
    workspace_cli.fill(config, CLAUDE)
    edit_config(
        config.root, "  projects: []\n", "  projects:\n    - path: ../billing\n"
    )
    later = cfg.load(config.root)
    lines: list[str] = []
    workspace_cli.fetch(later, prune=False, say=lines.append)
    assert "billing: no clone yet: the next start makes it" in lines
    workspace_cli.fill(later, CLAUDE)
    assert (clone_of(volumes, later, "billing") / "README").is_file()


def test_two_folders_named_shop_keep_apart_in_billing(
    tmp_path: Path, volumes: Volumes
) -> None:
    billing = repository(tmp_path / "billing")
    first = sandbox(tmp_path / "a", f"path: {billing}")
    second = sandbox(tmp_path / "b", f"path: {billing}")
    for config, text in ((first, "from a\n"), (second, "from b\n")):
        workspace_cli.fill(config, CLAUDE)
        clone = clone_of(volumes, config, "billing")
        git(clone, "switch", "-q", "-c", "feature/x")
        commit(clone, "work.txt", text)
    for config in (first, second):
        workspace_cli.fetch(config, prune=True, say=lambda _: None)
    for config, text in ((first, "from a"), (second, "from b")):
        namespace = workspace.clones(config)[1].namespace
        assert git(billing, "show", f"{namespace}/feature/x:work.txt") == text


def test_a_clone_that_fails_leaves_the_others_fetched(
    tmp_path: Path, volumes: Volumes
) -> None:
    billing = repository(tmp_path / "billing")
    config = sandbox(tmp_path, "path: ../billing")
    workspace_cli.fill(config, CLAUDE)
    for name in (None, "billing"):
        clone = clone_of(volumes, config, name)
        git(clone, "switch", "-q", "-c", "feature/x")
        commit(clone, "work.txt", "agent\n")
    real = workspace.outbound_bundle

    def refused(clone: workspace.Clone) -> Path | None:
        if clone.name is None:  # the main clone's, as one too big is
            raise AgboxError("the sandbox's branches came to 5000 MiB")
        return real(clone)

    with (
        mock.patch.object(workspace, "outbound_bundle", refused),
        pytest.raises(AgboxError, match="5000 MiB"),
    ):
        workspace_cli.fetch(config, prune=False, say=lambda _: None)
    namespace = workspace.clones(config)[1].namespace
    assert f"refs/remotes/{namespace}/feature/x" in refs(billing)
    assert "refs/remotes/agbox/feature/x" not in refs(config.root)


def _sent_in(config: cfg.Config, name: str | None) -> Path:
    [found] = [c for c in workspace.clones(config) if c.name == name]
    return found.transfer / "in" / workspace.INBOUND_BUNDLE


def test_a_start_sends_only_the_commits_the_clone_lacks(
    tmp_path: Path, volumes: Volumes
) -> None:
    billing = repository(tmp_path / "billing")
    git(billing, "branch", "dev")
    git(billing, "branch", "old")
    config = sandbox(tmp_path, "path: ../billing")
    workspace_cli.fill(config, CLAUDE)
    added = clone_of(volumes, config, "billing")
    bundle = _sent_in(config, "billing")
    assert bundle.is_file()  # the first time, everything

    # Nothing new: no bundle; every branch still there.
    workspace_cli.fill(config, CLAUDE)
    assert not bundle.exists()
    assert {"refs/remotes/host/dev", "refs/remotes/host/old"} <= set(refs(added))

    # One new commit, one branch gone: a bundle of that commit alone.
    commit(billing, "new.txt", "yours\n")
    git(billing, "branch", "-D", "old")
    git(billing, "tag", "v1")
    workspace_cli.fill(config, CLAUDE)
    assert "requires" in git(billing, "bundle", "verify", str(bundle))
    assert git(added, "rev-parse", "host/main") == git(billing, "rev-parse", "main")
    assert git(added, "rev-parse", "host/dev") == git(billing, "rev-parse", "dev")
    assert git(added, "rev-parse", "v1") == git(billing, "rev-parse", "v1")
    assert "refs/remotes/host/old" not in refs(added)
    assert not any(r.startswith("refs/agbox-incoming/") for r in refs(added))
    assert (added / "new.txt").read_text() == "yours\n"


def test_a_clone_that_lacks_what_a_bundle_builds_on_gets_everything(
    tmp_path: Path, volumes: Volumes
) -> None:
    billing = repository(tmp_path / "billing")
    config = sandbox(tmp_path, "path: ../billing")
    workspace_cli.fill(config, CLAUDE)
    # A commit the clone never got, remembered as if it had (a reset clone,
    # say), and a new one on top: the bundle would build on it.
    git(billing, "switch", "-q", "-c", "side")
    commit(billing, "side.txt", "1\n")
    [added_clone] = [c for c in workspace.clones(config) if c.name == "billing"]
    sent = added_clone.transfer.with_name(f"{added_clone.transfer.name}.sent")
    sent.write_text(sent.read_text() + git(billing, "rev-parse", "side") + "\n")
    commit(billing, "side.txt", "2\n")
    git(billing, "switch", "-q", "main")

    workspace_cli.fill(config, CLAUDE)
    added = clone_of(volumes, config, "billing")
    assert git(added, "rev-parse", "host/side") == git(billing, "rev-parse", "side")
    # Sent in full: nothing for it to build on.
    assert "requires" not in git(
        billing, "bundle", "verify", str(_sent_in(config, "billing"))
    )
