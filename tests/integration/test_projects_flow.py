# SPDX-License-Identifier: GPL-3.0-or-later
"""Added projects, each a clone of its own, end to end with real git: the
start, `agbox push` and `agbox pull` as the command line runs them, over
every clone. Docker is the one thing stood in for: each volume is a folder
here, and the helper script runs on it as the current user, as
test_workspace_flow.py runs it."""

from __future__ import annotations

import contextlib
import os
import shutil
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
from tests.helpers import ScriptedUI, edit_config, project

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
        over = binds.get(f"{volume['target']}/.ww")
        with _mounted(clone / ".ww", over):
            result = self._run(args, binds, clone)
        return result.returncode, (result.stdout + result.stderr).strip()

    def _run(
        self, args: list[str], binds: dict[str, str], clone: Path
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["sh", binds[workspace.HELPER_SCRIPT], args[-1]],
            env={
                **os.environ,
                **AGENT,
                "COPYFILE_DISABLE": "1",  # macOS tar: no ._ files
                "AGBOX_WORKSPACE": str(clone),
                "AGBOX_WORKSPACE_IN": binds[workspace.HELPER_IN],
                "AGBOX_WORKSPACE_OUT": binds[workspace.HELPER_OUT],
            },
            capture_output=True,
            text=True,
            check=False,
        )


@contextlib.contextmanager
def _mounted(target: Path, source: str | None) -> Iterator[None]:
    """`source` in place of `target`, as a bind mount covers what is there."""
    if source is None:
        yield
        return
    aside = target.with_name(target.name + "-covered")
    there = target.exists()
    if there:
        target.rename(aside)
    target.symlink_to(source)
    try:
        yield
    finally:
        target.unlink()
        if there:
            aside.rename(target)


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
    """A main project `shop` in `where`, adding `projects`."""
    where.mkdir(parents=True, exist_ok=True)
    root = project(where, "shop")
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
    assert workspace_cli.push(config) == 0
    added = clone_of(volumes, config, "billing")
    assert (added / "new.txt").read_text() == "yours\n"
    # While a session runs, its checkout stays; yours waits at host/<branch>.
    volumes.running = True
    commit(billing, "newer.txt", "yours\n")
    workspace_cli.push(config)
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


# ---- sandbox.copy, both ways


@pytest.fixture
def docs(tmp_path: Path, volumes: Volumes) -> tuple[cfg.Config, Path, Path]:
    """A sandbox that copies `docs` in: (settings, docs here, docs there)."""
    config = sandbox(tmp_path / "work")
    root = config.root
    (root / ".git" / "info" / "exclude").write_text("docs/\n")
    (root / "docs" / "sub").mkdir(parents=True)
    (root / "docs" / "a.md").write_text("a\n")
    (root / "docs" / "b.md").write_text("b\n")
    (root / "docs" / "sub" / "c.md").write_text("c\n")
    (root / "docs" / ".env").write_text("SECRET=mine\n")
    edit_config(root, "  copy: []\n", "  copy: [docs]\n")
    git(root, "commit", "-qam", "copy docs")
    config = cfg.load(root)
    workspace_cli.fill(config, CLAUDE)
    there = volumes.path(workspace.volume_name(config)) / "docs"
    assert (there / "sub" / "c.md").read_text() == "c\n"
    assert not (there / ".env").exists()
    return config, root / "docs", there


def pull(config: cfg.Config, *answers: object, yes: bool = False) -> ScriptedUI:
    """`agbox pull` in a terminal, its list answered (None: enter)."""
    ui = ScriptedUI(*answers)
    with (
        mock.patch("sys.stdin.isatty", return_value=True),
        mock.patch("sys.stdout.isatty", return_value=True),
        mock.patch.object(workspace_cli.tui, "Terminal", return_value=ui),
    ):
        assert workspace_cli.pull(config, prune=False, yes=yes) == 0
    assert ui.answers == []
    return ui


def test_pull_stores_the_checked_files(
    docs: tuple[cfg.Config, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    config, here, there = docs
    (there / "a.md").write_text("agent a\n")
    (there / "new" / "deep").mkdir(parents=True)
    (there / "new" / "deep" / "n.sh").write_text("echo\n")
    (there / "new" / "deep" / "n.sh").chmod(0o755)
    (there / "b.md").unlink()

    def stop(_: object) -> list[int]:
        raise workspace_cli.tui.AbortedError

    ui = pull(config, stop)
    [(_, (options, checked))] = ui.asked
    assert [o.split("  ")[0] for o in options] == [
        "docs/a.md",
        "docs/b.md",
        "docs/new/deep/n.sh",
    ]
    # Checked to begin with, but for what deletes a file of yours.
    assert checked == [True, False, True]
    assert (here / "a.md").read_text() == "a\n"  # ctrl-c: nothing stored
    assert not (here / "new").exists()
    pull(config, None)
    assert (here / "a.md").read_text() == "agent a\n"
    script = here / "new" / "deep" / "n.sh"
    assert script.read_text() == "echo\n"
    assert not script.stat().st_mode & 0o111
    assert (here / "b.md").exists()
    assert not list(here.rglob(".agbox-*"))
    # Known on both sides now; the file you kept goes in again.
    assert workspace_cli.push(config) == 0
    assert (there / "b.md").exists()
    capsys.readouterr()
    pull(config)
    assert "nothing new from the agent" in capsys.readouterr().err


def test_an_unchecked_file_stays_the_agent_s(
    docs: tuple[cfg.Config, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    config, here, there = docs
    (there / "a.md").write_text("agent a\n")
    (there / "sub" / "c.md").write_text("agent c\n")
    pull(config, [1])
    assert (here / "a.md").read_text() == "a\n"
    assert (here / "sub" / "c.md").read_text() == "agent c\n"
    assert "1 file(s) stay in the sandbox only" in capsys.readouterr().err
    # Not lost by a push, and asked about again: that one alone.
    assert workspace_cli.push(config) == 1
    assert (there / "a.md").read_text() == "agent a\n"
    ui = pull(config, None)
    assert len(ui.asked[0][1][0]) == 1
    assert (here / "a.md").read_text() == "agent a\n"


def test_the_list_shows_a_file_s_differences(
    docs: tuple[cfg.Config, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    config, _, there = docs
    (there / "a.md").write_text("agent\x1b[2J\n")
    ui: list[ScriptedUI] = []

    def look(_: object) -> list[int]:
        assert ui[0].look is not None
        ui[0].look(0)
        return []

    ui.append(ScriptedUI(look))
    with (
        mock.patch("sys.stdin.isatty", return_value=True),
        mock.patch("sys.stdout.isatty", return_value=True),
        mock.patch.object(workspace_cli.tui, "Terminal", return_value=ui[0]),
    ):
        workspace_cli.pull(config, prune=False, yes=False)
    out = capsys.readouterr().out
    assert "-a\n" in out
    assert "+agent\\x1b[2J" in out


def test_deletions_are_made_only_when_checked(
    docs: tuple[cfg.Config, Path, Path],
) -> None:
    config, here, there = docs
    (there / "b.md").unlink()
    pull(config, yes=True)
    assert (here / "b.md").exists()
    workspace_cli.push(config)
    (there / "b.md").unlink()
    pull(config, [0])
    assert not (here / "b.md").exists()


def test_a_file_you_changed_too_is_kept(docs: tuple[cfg.Config, Path, Path]) -> None:
    config, here, there = docs
    (there / "a.md").write_text("agent\n")
    (here / "a.md").write_text("mine\n")
    pull(config, None)
    assert (here / "a.md").read_text() == "mine\n"
    assert (here / "a.md.agbox").read_text() == "agent\n"
    # Changed while you were being asked: kept as well.
    workspace_cli.push(config)
    (there / "b.md").write_text("agent\n")

    def answer(_: object) -> list[int]:
        (here / "b.md").write_text("mine\n")
        return [0]

    pull(config, answer)
    assert (here / "b.md").read_text() == "mine\n"
    assert (here / "b.md.agbox").read_text() == "agent\n"


@pytest.mark.parametrize("running", [True, False])
def test_the_agent_s_changes_are_not_replaced_without_force(
    docs: tuple[cfg.Config, Path, Path],
    volumes: Volumes,
    running: bool,
    capsys: pytest.CaptureFixture[str],
) -> None:
    config, here, there = docs
    volumes.running = running
    (there / "a.md").write_text("agent\n")
    (here / "b.md").write_text("mine\n")
    assert workspace_cli.push(config) == 1
    workspace_cli.fill(config, CLAUDE)
    assert (there / "a.md").read_text() == "agent\n"
    assert (there / "b.md").read_text() == "b\n"
    assert "docs was not copied in: the agent changed 1 file(s)" in (
        capsys.readouterr().err
    )
    workspace_cli.after_session(config)
    assert "changed 1 file(s) of sandbox.copy" in capsys.readouterr().err
    assert workspace_cli.push(config, force=True) == 0
    assert (there / "a.md").read_text() == "a\n"
    assert (there / "b.md").read_text() == "mine\n"


def test_what_the_sandbox_may_not_write_stays_there(
    docs: tuple[cfg.Config, Path, Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    config, here, there = docs
    outside = tmp_path / "outside"
    outside.mkdir()
    (there / ".env").write_text("SECRET=agent\n")
    (there / ".GIT").mkdir()
    (there / ".GIT" / "config").write_text("[core]\n\tfsmonitor = evil\n")
    (there / cfg.CONFIG_NAME).write_text("agent: {}\n")
    (there / "link").symlink_to(outside)
    (there / "bad\x1b[2Jname").write_text("x\n")
    (there / "sub" / "ok.md").write_text("ok\n")
    # Here, a folder of yours that has become a link is not written through.
    (here / "sub" / "c.md").unlink()
    (here / "sub").rmdir()
    (here / "sub").symlink_to(outside)
    pull(config, yes=True)
    err = capsys.readouterr().err
    assert (here / ".env").read_text() == "SECRET=mine\n"
    assert not (here / ".GIT").exists()
    assert not (here / cfg.CONFIG_NAME).exists()
    assert not (here / "link").is_symlink()
    assert list(outside.iterdir()) == []
    assert "docs/.GIT: in a git directory" in err
    assert "\x1b" not in err
    assert "SECRET" not in err


def test_an_archive_that_names_other_paths_is_not_followed(
    docs: tuple[cfg.Config, Path, Path], tmp_path: Path
) -> None:
    import io
    import tarfile

    from agentic_sandboxes import copied

    config, here, _ = docs
    clone = workspace.Clone.of(config)
    copied.prepare(clone)
    with tarfile.open(clone.transfer / "out" / copied.ARCHIVE_FILE, "w") as archive:
        for name in ("docs/../evil", "/etc/evil", "README", "docs//x", "docs/fine"):
            member = tarfile.TarInfo(name)
            member.size = 2
            archive.addfile(member, io.BytesIO(b"x\n"))
    changes = copied.read(clone)
    new = [c.path for c in changes.found if c.kind == copied.NEW]
    assert new == ["docs/fine"]
    copied.store(changes, changes.found)
    assert (here / "fine").read_text() == "x\n"
    assert not (here.parent / "evil").exists()


@pytest.fixture
def ww_docs(tmp_path: Path, volumes: Volumes) -> tuple[cfg.Config, Path, Path]:
    """A project with ww that copies `.ww/documents` in: (settings, the
    documents here, where the sandbox sees them)."""
    config = sandbox(tmp_path / "work")
    root = config.root
    (root / ".git" / "info" / "exclude").write_text(".ww/\n")
    (root / "ww.json").write_text("{}\n")
    (root / ".ww" / "documents").mkdir(parents=True)
    (root / ".ww" / "documents" / "a.md").write_text("a\n")
    (root / ".ww" / "tasks").mkdir()
    edit_config(root, "  copy: []\n", "  copy: [.ww/documents/]\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "ww")
    config = cfg.load(root)
    return config, root / ".ww/documents", workspace.ww_store(config) / "documents"


@pytest.mark.parametrize("running", [False, True])
def test_copies_under_ww_go_where_the_sandbox_sees_them(
    ww_docs: tuple[cfg.Config, Path, Path], volumes: Volumes, running: bool
) -> None:
    config, here, there = ww_docs
    workspace_cli.fill(config, CLAUDE)
    assert (there / "a.md").read_text() == "a\n"
    # Nothing where the mount covers it, nor of ww's own state.
    assert not (clone_of(volumes, config, None) / ".ww").exists()
    assert sorted(p.name for p in there.parent.iterdir()) == ["documents"]
    (there.parent / "tasks").mkdir()
    (there.parent / "tasks" / "t.json").write_text("the sandbox's\n")
    volumes.running = running
    (here / "a.md").write_text("newer\n")
    workspace_cli.fill(config, CLAUDE)
    assert (there / "a.md").read_text() == "newer\n"
    (here / "a.md").write_text("newest\n")
    assert workspace_cli.push(config) == 0
    assert (there / "a.md").read_text() == "newest\n"
    assert (there.parent / "tasks" / "t.json").read_text() == "the sandbox's\n"


def test_copies_an_older_agbox_left_under_the_mount_come_in(
    ww_docs: tuple[cfg.Config, Path, Path],
) -> None:
    config, _, there = ww_docs
    workspace_cli.fill(config, CLAUDE)
    shutil.rmtree(there)  # remembered as copied in, and not there
    workspace_cli.fill(config, CLAUDE)
    assert (there / "a.md").read_text() == "a\n"


def test_the_agent_s_changes_under_ww_are_kept_and_pulled(
    ww_docs: tuple[cfg.Config, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    config, here, there = ww_docs
    workspace_cli.fill(config, CLAUDE)
    (there / "a.md").write_text("agent\n")
    workspace_cli.fill(config, CLAUDE)
    assert (there / "a.md").read_text() == "agent\n"
    assert ".ww/documents was not copied in" in capsys.readouterr().err
    pull(config, None)
    assert (here / "a.md").read_text() == "agent\n"


@pytest.mark.parametrize("entry", [".ww", ".ww/tasks", ".ww/Tasks/TASK-1"])
def test_ww_s_own_state_is_never_copied(
    ww_docs: tuple[cfg.Config, Path, Path], entry: str
) -> None:
    config, _, _ = ww_docs
    edit_config(config.root, "  copy: [.ww/documents/]\n", f"  copy: [{entry}]\n")
    config = cfg.load(config.root)
    with pytest.raises(cfg.ConfigError, match="ww's own state"):
        workspace_cli.fill(config, CLAUDE)
    assert list(workspace.ww_store(config).iterdir()) == []


def test_without_ww_its_folder_is_any_other(
    ww_docs: tuple[cfg.Config, Path, Path], volumes: Volumes
) -> None:
    config, _, there = ww_docs
    (config.root / "ww.json").unlink()
    workspace_cli.fill(config, CLAUDE)
    clone = clone_of(volumes, config, None)
    assert (clone / ".ww" / "documents" / "a.md").read_text() == "a\n"
    assert not there.exists()


def test_an_entry_that_is_not_here_is_named(
    ww_docs: tuple[cfg.Config, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    config, here, _ = ww_docs
    shutil.rmtree(here)
    workspace_cli.fill(config, CLAUDE)
    assert (
        f"`sandbox.copy`: .ww/documents was not copied in: no {here}"
        in capsys.readouterr().err
    )


def test_without_a_terminal_nothing_is_stored(
    docs: tuple[cfg.Config, Path, Path],
) -> None:
    config, here, there = docs
    (there / "a.md").write_text("agent\n")
    with mock.patch("sys.stdin.isatty", return_value=False):
        workspace_cli.pull(config, prune=False, yes=False)
    assert (here / "a.md").read_text() == "a\n"
