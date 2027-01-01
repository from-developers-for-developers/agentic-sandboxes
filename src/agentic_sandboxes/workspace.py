# SPDX-License-Identifier: GPL-3.0-or-later
"""The sandbox's workspace: the agent's own clone of the folder's repository.

The folder is not mounted at all. The agent works in a clone of its
repository kept in a Docker volume, mounted at the folder's own path. Nothing
it writes there reaches this machine: not its files, not its git config or
hooks. Only commits cross, as git bundles (and sandbox.copy's files, out only
as you choose: copied.py):

- yours go in at every start, during a session (hostwatch.py) and with
  `agbox push`: a bundle of your branches
  and tags, fetched into the clone as `host/<branch>`; the branch checked out
  where agbox started is the agent's too, brought up to date when it can be
  without touching the agent's work;
- the agent's come out with `agbox pull`: a bundle of its branches, fetched
  here as `refs/remotes/agbox/<branch>` (never your own branches or tags),
  every object checked by git as it arrives.

The git work inside the volume runs in a helper container (`docker.py`,
`assets/workspace.sh`) with no network, as the agent's user; this module
prepares what goes in, checks what comes out, and owns the names and paths.

With `sandbox.projects`, each added project's repository is cloned the same
way, at its own path, in a volume of its own (a `Clone`): its branches come
out as `agbox-<main folder's Docker name>/<branch>` in its repository, apart from the
`agbox/<branch>` a sandbox of its own fetches there.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from . import gitrepos, hidden
from .config import (
    Config,
    ConfigError,
    data_dir,
    is_repository,
    replacements,
    write_in_folder,
)
from .errors import AgboxError
from .rules import RULES_NAME
from .sandboxfolders import SandboxFolder, overlap

# Where the helper container finds what goes in and leaves what comes out.
HELPER_DIR = "/run/agbox-workspace"
HELPER_IN = f"{HELPER_DIR}/in"
HELPER_OUT = f"{HELPER_DIR}/out"
HELPER_SCRIPT = f"{HELPER_DIR}/workspace.sh"
# The compose file's name for the main clone's volume (an added project's:
# Clone.compose_key).
WORKSPACE_KEY = "workspace"
# The helper's actions (assets/workspace.sh).
START = "start"
SYNC_GIT = "sync-git"
SYNC_FILES = "sync-files"
FOLDERS = "folders"
EXPORT = "export"
EXPORT_FILES = "export-files"
MERGE_FILES = "merge-files"

INBOUND_BUNDLE = "host.bundle"
# Every branch and tag of yours, "<object> <ref>" a line: the bundle holds
# only the commits the clone doesn't have yet, so it can't say which refs
# there are (git leaves an unchanged one out of it).
REFS_FILE = "refs"
# The helper's exit code when the clone lacks what a bundle builds on: agbox
# sends everything again.
NEEDS_EVERYTHING = 75
OUTBOUND_BUNDLE = "sandbox.bundle"
REMOTES_FILE = "remotes"
BRANCH_FILE = "branch"
HEAD_FILE = "head"
COPY_DIR = "copy"
COPY_LIST = "copy-list"
# sandbox.folders in the clone, "new|kept <path>" a line (new: its folder on
# this machine was made just now).
FOLDERS_FILE = "folders"
LIMIT_FILE = "limit"  # the most export-files may archive, in bytes
SHARED_FILE = "shared"  # the shared folder's path (Config.shared)
# What merge-files does, "<hash the clone's has, or -> <path>" a line, and
# (in out/) the paths it did.
MERGE_FILE = "merge"
REMOVE_FILE = "remove"
MERGED_FILE = "merged"
MOUNTPOINTS_FILE = "mountpoints"
REPORT_FILE = "report"
# Your uncommitted work, as a patch git applies in the clone (uncommitted()).
UNCOMMITTED_PATCH = "uncommitted.patch"
# A patch larger than this stays out, whole.
MAX_UNCOMMITTED_BYTES = 256 * 2**20
# Paths a single `git diff` names, at most.
_PATHS_PER_DIFF = 500
# What `agbox pull` takes from the sandbox: its branches, as agbox/<branch>.
SANDBOX_NAMESPACE = "agbox"
# Big enough for any source repository; a bundle larger than this is refused
# rather than fetched.
MAX_BUNDLE_BYTES = 4 * 2**30
MAX_REPORT_BYTES = 64 * 1024

# In folder(): what sandbox.folders keeps for the sandbox.
KEPT_DIR = "folders"


def volume_name(config: Config) -> str:
    """The Docker volume that holds the clone: one per folder, whichever agent
    runs, made by the helper before the sandbox starts."""
    return f"agbox-{config.folder_id}_workspace"


@dataclass(frozen=True)
class Clone:
    """One repository the sandbox works in a clone of: the main
    folder's, or an added project's. Its volume, transfer folder and the
    prefix its branches are fetched under are the sandbox's (named after the
    main folder): a sandbox of the added project itself keeps its own."""

    sandbox: Config  # the main project's settings
    folder: Config  # the cloned folder's own (the sandbox's, for the main one)
    name: str | None = None  # the added project's name; None: the main folder

    @classmethod
    def of(cls, config: Config) -> Clone:
        """The main folder's clone."""
        return cls(config, config)

    @property
    def root(self) -> Path:
        return self.folder.root

    @property
    def volume(self) -> str:
        """Keyed by the added folder (its name and a hash of its path), never
        by the name it goes by here: a name moved to another folder must not
        reuse the first one's clone, and fetch its history there."""
        main = volume_name(self.sandbox)
        return f"{main}-{self.folder.folder_id}" if self.name else main

    @property
    def compose_key(self) -> str:
        """The clone's volume as the compose file names it."""
        return f"{WORKSPACE_KEY}-{self.name}" if self.name else WORKSPACE_KEY

    @property
    def transfer(self) -> Path:
        """The bundles and files of one helper run, and its report."""
        main = transfer_dir(self.sandbox)
        if self.name is None:
            return main
        return main.with_name(f"{main.name}-{self.folder.folder_id}")

    @property
    def namespace(self) -> str:
        """Its branches in the folder's repository: agbox/<branch> for the
        main folder; for an added one agbox-<main folder's Docker name>/
        <branch>, a hash of the main folder's path in it: two main folders
        of one name adding one project must not overwrite, or prune, each
        other's."""
        if self.name is None:
            return SANDBOX_NAMESPACE
        return f"{SANDBOX_NAMESPACE}-{self.sandbox.folder_id}"

    @property
    def label(self) -> str:
        """Before a line about it: nothing for the main folder."""
        return f"{self.name}: " if self.name else ""


def clones(config: Config) -> list[Clone]:
    """Every repository the sandbox clones: the main folder's (but for a
    folder of repositories, Config.cloned), then each added project's."""
    return [
        *([Clone.of(config)] if config.cloned else []),
        *(Clone(config, p.config, p.name) for p in config.projects),
    ]


def folder(config: Config) -> Path:
    """What the workspace keeps on this machine for the folder: the
    sandbox's own folders (sandbox.folders) and what was copied in last. Kept
    with agbox's data, not its cache, since `agbox reset` without --all must
    keep it."""
    return data_dir() / "workspaces" / config.state_dir.name


def transfer_dir(config: Config) -> Path:
    """The main folder's clone's transfer folder (Clone.transfer)."""
    return config.state_dir / "workspace"


def kept_folder(config: Config, entry: SandboxFolder) -> Path:
    """Where a folder of the sandbox's own is on this machine."""
    return folder(config) / KEPT_DIR / entry.store_name


def kept_on_disk(config: Config) -> list[Path]:
    """The sandbox's own folders there are, those of entries since taken out
    of sandbox.folders too."""
    where = folder(config) / KEPT_DIR
    if where.is_symlink() or not where.is_dir():
        return []
    return sorted(where.iterdir())


def make_folders(config: Config) -> list[SandboxFolder]:
    """The sandbox's own folders, private, before it starts; those made just
    now. Never through a link."""
    made = []
    for entry in config.extra_folders:
        if entry.source is not None:
            continue
        path = kept_folder(config, entry)
        new = not path.exists()
        for step in (folder(config), path.parent, path):
            if step.is_symlink():
                raise ConfigError(
                    f"{step} is a symbolic link; remove it and start again"
                )
            step.mkdir(mode=0o700, parents=True, exist_ok=True)
        if new:
            made.append(entry)
    return made


def check_folders(config: Config, started_in: Path | None) -> list[str]:
    """Refuse sandbox.folders that would cover files git holds, or show the
    agent what it must not see; lines for you about those not there."""
    kept = [entry for entry in config.extra_folders if entry.source is None]
    if kept:
        _, head = checked_out(config, started_in or config.root)
        files = tracked(config.root, head)
        for entry in kept:
            inside = [f for f in files if overlap(f, entry.at)]
            if inside:
                more = len(inside) - MAX_NAMED
                raise ConfigError(
                    f"`sandbox.folders`: git holds files at {entry.at}, which the "
                    "sandbox's own folder would cover, and the agent's git see as "
                    f"deleted: {', '.join(inside[:MAX_NAMED])}"
                    + (f" and {more} more" if more > 0 else "")
                )
    return shown_folders(config)[1]


MAX_NAMED = 5


def shown_folders(config: Config) -> tuple[list[tuple[Path, str]], list[str]]:
    """The project's folders the sandbox gets to read (`from`), each checked
    now: (folder here, path there), and a line for each that isn't here."""
    found, missing = [], []
    for entry in config.extra_folders:
        if entry.source is None:
            continue
        source = config.root / entry.source
        no_link_on_the_way(config.root, source, entry.source, "sandbox.folders")
        if not os.path.lexists(source):
            missing.append(
                f"`sandbox.folders`: {entry.at} is not in the sandbox: no {source}"
            )
            continue
        if not source.is_dir():
            raise ConfigError(f"`sandbox.folders`: {source} is not a folder")
        _check_shown(config, entry.source)
        found.append((source, entry.at))
    return found, missing


def _check_shown(config: Config, source: str) -> None:
    """All of a mounted folder is readable: nothing in it may be hidden or
    replaced, a git directory (its config may hold a token) or a socket."""
    where = f"`sandbox.folders`: from: {source}"

    def failed(error: OSError) -> None:
        raise ConfigError(f"{where}: can't be looked through ({error})")

    files, folders = [], [source]
    for dirpath, dirnames, filenames in os.walk(config.root / source, onerror=failed):
        here = Path(dirpath)
        rel = here.relative_to(config.root)
        for name in (*dirnames, *filenames):
            if name.casefold() == ".git":
                raise ConfigError(f"{where} holds a git directory ({rel / name})")
        folders += [(rel / name).as_posix() for name in dirnames]
        for name in filenames:
            files.append((rel / name).as_posix())
            if (here / name).is_socket():
                raise ConfigError(f"{where} holds a socket ({rel / name})")
    covered_files, covered_dirs = hidden.match(files, config.hidden, folders, source)
    covered = [*covered_files, *covered_dirs]
    covered += [
        path.relative_to(config.root).as_posix()
        for path in replacements(config)
        if config.root in path.parents
        and overlap(path.relative_to(config.root).as_posix(), source)
    ]
    if covered:
        raise ConfigError(
            f"{where} would show the agent what `security.hidden` or "
            f"`security.replace` keeps from it: {', '.join(covered[:MAX_NAMED])}"
        )


def prepare_folders(clone: Clone, made: list[SandboxFolder]) -> bool:
    """Write what the helper (FOLDERS) needs to make room for the sandbox's
    own folders in the clone; whether there are any."""
    kept = [e for e in clone.folder.extra_folders if e.source is None]
    if clone.name is not None or not kept:
        return False
    inbound = _fresh(clone.transfer / "in")
    _fresh(clone.transfer / "out")
    lines = [f"{'new' if entry in made else 'kept'} {entry.at}\n" for entry in kept]
    _write(inbound / FOLDERS_FILE, "".join(lines))
    return True


@dataclass(frozen=True)
class Inbound:
    """What a start or `agbox push` sends in."""

    branch: str | None  # checked out where agbox started (None: detached)
    # The objects your branches and tags point at, sent: the clone has them
    # once the helper has taken them in (remember_sent).
    sent: list[str]
    head: str  # the commit checked out there
    remotes: list[tuple[str, str]]  # the remotes the clone gets, (name, URL)
    skipped: list[str]  # remotes left out, and why
    copied: list[str]  # sandbox.copy entries found, relative paths
    # What of your uncommitted work stays out of the clone, and why: lines
    # for you.
    left_out: list[str] = field(default_factory=list)


def check_repository(clone: Clone) -> None:
    """The folder must be the top of a git repository with a commit: the
    clone is made from it."""
    config = clone.folder
    whose = (
        f"added project `{clone.name}` ({config.root})"
        if clone.name
        else str(config.root)
    )
    top = _git(config.root, "rev-parse", "--show-toplevel")
    if top is None:
        raise AgboxError(
            f"the sandbox works in a clone of a git repository, and {whose} is "
            "not one: run `git init` there and commit (keeping what "
            "`security.hidden` matches out of it, in .gitignore), then start "
            "again"
            + (
                ""
                if clone.name or not git_repositories(config.root)
                else "; or, for a folder of repositories, list them in "
                "`sandbox.projects` (`agbox init` there proposes it)"
            )
        )
    if Path(top).resolve() != config.root.resolve():
        raise AgboxError(
            f"the sandbox clones the repository a folder is the top of, "
            f"and {whose} is inside {top}: name that folder instead"
        )
    if _git(config.root, "rev-parse", "--verify", "--quiet", "HEAD") is None:
        raise AgboxError(
            f"the sandbox needs a commit to clone, and {whose} has none "
            "yet: commit something there, then start again"
        )


def check_repositories(config: Config) -> None:
    """check_repository() of every folder the sandbox clones: the main
    folder, unless it is a folder of repositories (Config.cloned: then it
    has projects, and none of it is cloned)."""
    found = clones(config)
    assert found, "a folder that is not cloned has projects"
    for clone in found:
        check_repository(clone)


def first_commit(root: Path, patterns: list[str], ignored: list[str]) -> list[str]:
    """`git init` in `root` and a first commit of what it holds, never of a
    file `patterns` (`security.hidden`) match: their paths, and `ignored`
    (agbox.local.yaml), go into .gitignore first; one still listed after that
    stops it before anything is added. Repositories inside are left out.
    Returns the paths added to .gitignore."""
    _checked(root, ["init", "-q"], "git init")
    found = _untracked(root)
    files, dirs = hidden.match(found, patterns)
    lines = [
        *(_ignore_line(f) for f in files),
        *(_ignore_line(d) + "/" for d in dirs),
        *(
            _ignore_line(name)
            for name in ignored
            if _git(root, "check-ignore", "-q", name) is None
        ),
    ]
    if lines:
        gitignore = root / ".gitignore"
        text = gitignore.read_text(encoding="utf-8") if gitignore.is_file() else ""
        lead = "\n" if text and not text.endswith("\n") else ""
        write_in_folder(
            gitignore,
            lead
            + ("\n" if text else "")
            + "# agbox: hidden from the agent, or yours alone\n"
            + "".join(f"{line}\n" for line in lines),
            append=True,
        )
    found = _untracked(root)
    left = hidden.match(found, patterns)
    if left[0] or left[1]:
        raise AgboxError(
            f"{', '.join([*left[0], *left[1]][:3])} in {root} would be committed, and "
            "`security.hidden` matches it: nothing was committed; keep it out "
            "(.gitignore), then commit yourself"
        )
    _checked(
        root,
        ["--literal-pathspecs", "add", "--pathspec-from-file=-", "--pathspec-file-nul"],
        "git add",
        "".join(f"{p}\0" for p in found),
    )
    _checked(root, ["commit", "-q", "-m", "First commit"], "git commit")
    return [*files, *dirs]


def _untracked(root: Path) -> list[str]:
    """The files git would add, but for repositories inside ("name/")."""
    return [
        p
        for p in _listed(root, ["ls-files", "-o", "--exclude-standard", "-z"])
        if not p.endswith("/")
    ]


def files_going_in(root: Path) -> list[str] | None:
    """The files of the folder that git brings into the sandbox: those its
    checked-out commit and its index hold; before a first commit, those one
    would take. Relative; None when the folder is no repository's top."""
    if not is_repository(root):
        return None
    index = _listed(root, ["ls-files", "-z"])
    head = _run_git(root, ["rev-parse", "-q", "--verify", "HEAD^{commit}"])
    if head.returncode != 0:
        return sorted({*index, *_untracked(root)})
    return sorted({*index, *tracked(root, head.stdout.strip())})


def _ignore_line(rel: str) -> str:
    """A .gitignore line for exactly this path from the top."""
    if "\n" in rel or "\r" in rel:
        raise AgboxError(f"{rel!r}: a file name with a line break; commit yourself")
    escaped = re.sub(r"([\\*?\[])", r"\\\1", rel)
    if escaped.endswith(" "):
        escaped = escaped[:-1] + "\\ "
    return f"/{escaped}"


def _checked(root: Path, args: list[str], what: str, stdin: str | None = None) -> None:
    result = _run_git(root, args, stdin)
    if result.returncode != 0:
        raise AgboxError(
            f"{what} in {root} failed: {result.stderr.strip() or result.returncode}"
        )


def git_repositories(folder: Path) -> list[str]:
    """The repositories right inside `folder` (`NAME/.git`, a folder or a
    worktree's file), by name, sorted: what a folder of repositories holds.
    Hidden folders and links are left out; so is a `.git` that is a link."""
    try:
        entries = sorted(os.scandir(folder), key=lambda e: e.name)
    except OSError:
        return []
    found = []
    for entry in entries:
        if entry.name.startswith(".") or not entry.is_dir(follow_symlinks=False):
            continue
        dot_git = Path(entry.path) / ".git"
        if dot_git.is_symlink() or not (dot_git.is_dir() or dot_git.is_file()):
            continue
        found.append(entry.name)
    return found


def start_of(clone: Clone, started_in: Path | None) -> Path:
    """Whose checkout the clone follows: the main folder's where agbox
    started (`started_in`: a worktree of it, say; None: the folder); an
    added project's own folder."""
    return (started_in or clone.root) if clone.name is None else clone.root


def checkout_of(config: Config, start: Path) -> Path:
    """Whose checkout agbox follows from `start`: a worktree of the folder's
    repository has its own; anywhere else, the folder's."""
    if start.resolve() != config.root.resolve():
        own = _git(
            config.root, "rev-parse", "--path-format=absolute", "--git-common-dir"
        )
        theirs = _git(start, "rev-parse", "--path-format=absolute", "--git-common-dir")
        if own is not None and theirs is not None and Path(own) == Path(theirs):
            return start
    return config.root


def checked_out(config: Config, start: Path) -> tuple[str | None, str]:
    """(branch, commit) checked out where agbox started: a worktree of the
    folder's repository has its own; anywhere else, the folder's."""
    where = checkout_of(config, start)
    branch = _git(where, "symbolic-ref", "--quiet", "--short", "HEAD")
    head = _git(where, "rev-parse", "--verify", "--quiet", "HEAD")
    if head is None:
        raise AgboxError(f"{where} has no commit checked out to start from")
    return branch or None, head


def prepare_inbound(
    clone: Clone, start: Path, git: bool, files: bool, leave: Iterable[str] = ()
) -> Inbound:
    """Write what the helper takes in: with `git`, a bundle of your branches
    and tags, the remotes, the branch checked out where agbox started and
    what you haven't committed there; with `files`, the sandbox.copy
    entries but those of `leave`. Returns what it wrote."""
    config = clone.folder
    inbound = _fresh(clone.transfer / "in")
    _fresh(clone.transfer / "out")
    branch, head = checked_out(config, start)
    remotes: list[tuple[str, str]] = []
    skipped: list[str] = []
    sent: list[str] = []
    left_out: list[str] = []
    if git:
        yours = refs(config.root)
        sent = sorted({obj for obj, _ in yours})
        _write(inbound / REFS_FILE, "".join(f"{o} {r}\n" for o, r in yours))
        _bundle_new(clone, yours, inbound / INBOUND_BUNDLE)
        for remote in gitrepos.read(config.root):
            if remote.secret:
                skipped.append(
                    f"{remote.name}: its URL holds a password or token, which "
                    "the sandbox must not get"
                )
            elif "\n" in remote.url or "\n" in remote.name:
                skipped.append(f"{remote.name}: its URL spans lines")
            else:
                remotes.append((remote.name, remote.url))
        _write(inbound / REMOTES_FILE, "".join(f"{n} {u}\n" for n, u in remotes))
        _write(inbound / BRANCH_FILE, f"{branch}\n" if branch else "")
        _write(inbound / HEAD_FILE, f"{head}\n")
        _write(inbound / SHARED_FILE, f"{config.shared}\n")
        points = mountpoints(config, covered(clone, start))
        _write(inbound / MOUNTPOINTS_FILE, "".join(f"{p}\n" for p in points))
        left_out = uncommitted(clone, start, inbound / UNCOMMITTED_PATCH)
    copied: list[str] = []
    if files:
        copied = _copy_in(clone, inbound / COPY_DIR, set(leave), left_out)
        _write(inbound / COPY_LIST, "".join(f"{entry}\n" for entry in copied))
    return Inbound(branch, sent, head, remotes, skipped, copied, left_out)


def refs(root: Path) -> list[tuple[str, str]]:
    """(object, ref) of every branch and tag."""
    listed = _run_git(
        root,
        [
            "for-each-ref",
            "--format=%(objectname) %(refname)",
            "refs/heads",
            "refs/tags",
        ],
    )
    if listed.returncode != 0:
        raise AgboxError(f"could not list {root}'s branches: {listed.stderr.strip()}")
    found = []
    for line in listed.stdout.splitlines():
        obj, _, ref = line.partition(" ")
        if obj and ref and "\n" not in ref:
            found.append((obj, ref))
    return found


def has_sent(clone: Clone, yours: list[tuple[str, str]]) -> bool:
    """Whether the clone has what these branches and tags point at."""
    return {obj for obj, _ in yours} <= set(_sent(clone))


def _bundle_new(clone: Clone, yours: list[tuple[str, str]], bundle: Path) -> None:
    """A bundle of what the clone doesn't have yet: everything, the first
    time; after that, only the commits since what it took in last (none:
    no bundle at all). A clone that lost some of those asks again
    (NEEDS_EVERYTHING), and gets everything."""
    root = clone.root
    known = _still_here(root, _sent(clone))
    if yours and {obj for obj, _ in yours} <= set(known):
        return  # nothing new
    args = ["bundle", "create", "--quiet", str(bundle), "--branches", "--tags"]
    if known:
        args += ["--not", *known]
    result = _run_git(root, args)
    if result.returncode != 0 and "empty bundle" not in result.stderr:
        raise AgboxError(
            f"could not bundle {root}'s branches for the sandbox; see `git bundle "
            f"create` there ({result.stderr.strip()})"
        )


def _sent_file(clone: Clone) -> Path:
    return clone.transfer.with_name(f"{clone.transfer.name}.sent")


def _sent(clone: Clone) -> list[str]:
    try:
        text = _sent_file(clone).read_text(encoding="utf-8")
    except OSError:
        return []
    return [line for line in text.split() if re.fullmatch(r"[0-9a-f]{40,64}", line)]


def _still_here(root: Path, objects: list[str]) -> list[str]:
    """Those of `objects` the folder's repository still has: one it no longer
    has can't be named to leave out."""
    if not objects:
        return []
    result = _run_git(
        root,
        ["cat-file", "--batch-check=%(objectname)"],
        "".join(f"{o}\n" for o in objects),
    )
    return [line for line in result.stdout.split() if line in set(objects)]


def remember_sent(clone: Clone, inbound: Inbound) -> None:
    """After the helper took `inbound` in: the clone has these now."""
    path = _sent_file(clone)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        path.unlink()
    path.write_text("".join(f"{o}\n" for o in inbound.sent), encoding="utf-8")


def forget_sent(clone: Clone) -> None:
    """The next bundle holds everything."""
    _sent_file(clone).unlink(missing_ok=True)


@dataclass(frozen=True)
class Covered:
    """What the agent must not see as it is in the clones, as absolute paths
    (the same inside the sandbox): hidden files, hidden folders, and
    replaced paths mapped to their stand-ins. A replaced path is listed only
    among the replacements."""

    files: list[Path]
    dirs: list[Path]
    replaced: dict[Path, Path]

    def paths(self) -> list[Path]:
        return [*self.files, *self.dirs, *self.replaced]


def tracked(root: Path, commit: str) -> list[str]:
    """The files of `commit` in the folder's repository (links among them,
    not submodules), relative: what the clone checks out."""
    listed = _run_git(root, ["ls-tree", "-r", "-z", "--full-tree", commit])
    if listed.returncode != 0:
        raise AgboxError(
            f"could not list the files of {commit} in {root}: {listed.stderr.strip()}"
        )
    found = []
    for entry in listed.stdout.split("\0"):
        info, _, path = entry.partition("\t")
        if path and info.split(" ")[1:2] == ["blob"]:
            found.append(path)
    return found


def covered(clone: Clone, start: Path) -> Covered:
    """What `hidden` and `replace` cover in one clone: the files of the commit
    it checks out (the one checked out at `start`) that `hidden` matches, and
    every replaced path. Found from git, not by walking the folder: a file
    git doesn't hold never reaches the clone (sandbox.copy leaves hidden ones
    out itself)."""
    config = clone.folder
    _, head = checked_out(config, start)
    files, dirs = hidden_in(clone, tracked(config.root, head))
    replaced = replacements(config)
    return Covered(
        [config.root / f for f in files if config.root / f not in replaced],
        [config.root / d for d in dirs if config.root / d not in replaced],
        replaced,
    )


def sandbox_covered(config: Config, started_in: Path | None) -> Covered:
    """covered() of every clone the sandbox has, each by its own settings (an
    added project's `hidden` holds the main one's)."""
    found = Covered([], [], {})
    for clone in clones(config):
        one = covered(clone, start_of(clone, started_in))
        found.files.extend(one.files)
        found.dirs.extend(one.dirs)
        found.replaced.update(one.replaced)
    return found


def uncommitted(clone: Clone, start: Path, patch: Path) -> list[str]:
    """Write what you haven't committed where agbox started as one patch for
    `git apply` in the clone: the changes to the files git's index holds,
    staged or not, new files you staged included (`git diff HEAD`), less
    every path `hidden` matches or `replace` covers, letter case ignored.
    Untracked files never come in, whatever `.gitignore` says: stage one to
    bring it. Found with git alone, never by walking the folder. Returns
    lines for you about what stayed out; writes no patch when there is
    nothing to bring."""
    config = clone.folder
    top = Path(_git(checkout_of(config, start), "rev-parse", "--show-toplevel") or "")
    if not top.is_absolute():
        return []
    left_out: list[str] = []
    candidates = sorted(
        _listed(
            top,
            ["diff", "HEAD", "--name-only", "-z", "--no-renames", "--no-relative"]
            + ["--ignore-submodules=all"],
        )
    )
    if not candidates:
        return left_out
    hidden_files, hidden_dirs = hidden_in(clone, candidates)
    replaced = {
        path.relative_to(config.root).as_posix().casefold()
        for path in replacements(config)
        if config.root in path.parents
    }
    covering = (
        {*(f.casefold() for f in hidden_files), *replaced},
        [d.casefold() for d in (*hidden_dirs, *replaced)],
    )
    kept = [rel for rel in candidates if not is_covered(rel.casefold(), *covering)]
    if not kept:
        return left_out
    _diff(top, kept, patch)
    size = patch.stat().st_size if patch.exists() else 0
    if size > MAX_UNCOMMITTED_BYTES:
        patch.unlink()
        left_out.append(
            f"your uncommitted changes come to {size // 2**20} MiB, more than the "
            f"{MAX_UNCOMMITTED_BYTES // 2**20} MiB agbox brings into the sandbox: "
            "commit them instead"
        )
    elif size == 0:
        patch.unlink(missing_ok=True)
    return left_out


def _listed(top: Path, args: list[str]) -> list[str]:
    """The NUL-separated paths a git command lists."""
    result = subprocess.run(
        ["git", "-C", str(top), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise AgboxError(
            f"could not list what you haven't committed in {top}: "
            + result.stderr.decode("utf-8", "replace").strip()
        )
    return [
        p for p in result.stdout.decode("utf-8", "surrogateescape").split("\0") if p
    ]


def _diff(top: Path, paths: list[str], patch: Path) -> None:
    """`git diff HEAD --binary` of `paths` (and nothing else) into `patch`,
    in the format `git apply` takes whatever your git config says."""
    args = [
        "--literal-pathspecs",
        "diff",
        "HEAD",
        "--binary",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--no-relative",
        "--ignore-submodules=all",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--",
    ]
    with patch.open("ab") as writing:
        for at in range(0, len(paths), _PATHS_PER_DIFF):
            chunk = paths[at : at + _PATHS_PER_DIFF]
            writing.write(_git_bytes(top, [*args, *chunk]))
            if writing.tell() > MAX_UNCOMMITTED_BYTES:
                return


def _git_bytes(top: Path, args: list[str]) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(top), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise AgboxError(
            f"could not take what you haven't committed in {top}: "
            + result.stderr.decode("utf-8", "replace").strip()
        )
    return result.stdout


def _outer(clone: Clone) -> str | None:
    """Where an added project is inside a folder of repositories, relative
    to it ("api", "team/api"); None for any other clone."""
    main = clone.sandbox.root
    if clone.name is None or clone.sandbox.cloned or main not in clone.root.parents:
        return None
    return clone.root.relative_to(main).as_posix()


def hidden_in(
    clone: Clone, files: Iterable[str], folders: Iterable[str] = ()
) -> tuple[list[str], list[str]]:
    """hidden.match() of a clone's paths (relative to its folder) by its own
    `hidden`, and, for a project inside a folder of repositories, by that
    folder's `hidden` too, matched from there: `api/config/key.json` there
    covers `config/key.json` in the clone of `api`. The shared folder is
    searched everywhere."""
    files, folders = list(files), list(folders)
    shared = clone.folder.shared
    found_files, found_dirs = hidden.match(files, clone.folder.hidden, folders, shared)
    outer = _outer(clone)
    if outer is None:
        return found_files, found_dirs
    outer_files, outer_dirs = hidden.match(
        [f"{outer}/{f}" for f in files],
        clone.sandbox.hidden,
        [outer, *(f"{outer}/{d}" for d in folders)],
        f"{outer}/{shared}",
    )
    for found in outer_dirs:
        if not found.startswith(f"{outer}/"):
            # Refused when the settings were read (config._projects).
            raise ConfigError(f"{clone.root} is hidden from the agent; not cloning it")
    prefix = len(outer) + 1
    return (
        sorted({*found_files, *(f[prefix:] for f in outer_files)}),
        sorted({*found_dirs, *(d[prefix:] for d in outer_dirs)}),
    )


def mountpoints(config: Config, found: Covered) -> list[str]:
    """The paths the sandbox mounts over in the clone (hidden and replaced
    ones, the rules file, its own folders), relative: Docker makes those it
    doesn't find there as root's, and the helper gives them to the agent's
    user, so git can write there later."""
    rules = config.root / RULES_NAME
    ruled = not config.is_global and rules.is_file() and not rules.is_symlink()
    found_paths = {
        str(path.relative_to(config.root))
        for path in (*found.paths(), rules)
        if config.root in path.parents and (path != rules or ruled)
    }
    found_paths |= {e.at for e in config.extra_folders if e.source is None}
    return sorted(p for p in found_paths if "\n" not in p)


def _copy_in(
    clone: Clone, target: Path, leave: set[str], left_out: list[str]
) -> list[str]:
    """Copy sandbox.copy's files and folders under `target`: regular files
    only (no links), nothing `hidden` matches, nothing `replace` shows a
    stand-in for. Only the entries are searched, never the whole folder.
    Returns the entries found; a line for each that is not here goes to
    `left_out`."""
    config = clone.folder
    # The shared folder's files go in one by one (shared.py).
    entries = [entry for entry in config.copy if entry != config.shared]
    if not entries:
        return []
    replaced = {
        path.relative_to(config.root).as_posix()
        for path in replacements(config)
        if config.root in path.parents
    }
    found = []
    for entry in entries:
        source = config.root / entry
        if entry in leave:
            continue
        if not os.path.lexists(source):
            left_out.append(f"`sandbox.copy`: {entry} was not copied in: no {source}")
            continue
        no_link_on_the_way(config.root, source, entry)
        files, folders = listing(config.root, source)
        hidden_files, hidden_dirs = hidden_in(clone, files, folders)
        hiding = (set(hidden_files) | replaced, hidden_dirs)
        if is_covered(Path(entry).as_posix(), *hiding):
            raise ConfigError(
                f"`sandbox.copy`: {entry} is hidden from the agent; show a stand-in "
                "with `security.replace` instead"
            )
        if not source.is_dir() and not source.is_file():
            continue
        if source.is_dir():  # an empty one too: the helper copies what is here
            (target / entry).mkdir(parents=True, exist_ok=True)
        for rel in files:
            if not is_covered(rel, *hiding):
                copy_file(config.root / rel, target / rel)
        found.append(entry)
    return found


def held(root: Path, entries: list[str]) -> set[str]:
    """The files git holds among sandbox.copy's entries: its index's."""
    if not entries:
        return set()
    return set(_listed(root, ["ls-files", "-z", "--", *entries]))


def is_covered(rel: str, files: set[str], dirs: list[str]) -> bool:
    return rel in files or any(rel == d or rel.startswith(f"{d}/") for d in dirs)


def listing(root: Path, source: Path) -> tuple[list[str], list[str]]:
    """(files, folders) of one sandbox.copy entry, relative to the folder:
    regular files only, no links, nothing reached through one."""
    rel = source.relative_to(root).as_posix()
    if source.is_symlink():
        return [], []
    if source.is_file():
        return [rel], []
    if not source.is_dir():
        return [], []
    files: list[str] = []
    folders: list[str] = [rel]
    for dirpath, dirnames, filenames in os.walk(source):
        here = Path(dirpath)
        dirnames[:] = [d for d in dirnames if not (here / d).is_symlink()]
        folders += [(here / d).relative_to(root).as_posix() for d in dirnames]
        for name in filenames:
            path = here / name
            if not path.is_symlink() and path.is_file():
                files.append(path.relative_to(root).as_posix())
    return files, folders


def no_link_on_the_way(
    root: Path, path: Path, entry: str, setting: str = "sandbox.copy"
) -> None:
    for step in (path, *path.parents):
        if step == root:
            return
        if step.is_symlink():
            raise ConfigError(
                f"`{setting}`: {entry} goes through a symbolic link "
                f"({step.relative_to(root)}); name the real file or folder"
            )


def copy_file(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as reading, target.open("xb") as writing:
        shutil.copyfileobj(reading, writing)
    shutil.copymode(source, target)


def report(clone: Clone) -> list[str]:
    """The lines the helper reported, read without following a link. They
    come from the agent's repository (branch names): print them with
    approval.shown."""
    path = clone.transfer / "out" / REPORT_FILE
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return []
    except OSError as error:
        raise AgboxError(f"could not read the sandbox's report ({error})") from None
    with os.fdopen(descriptor, "rb") as reading:
        if not stat.S_ISREG(os.fstat(reading.fileno()).st_mode):
            raise AgboxError(f"{path} is not a file; agbox reads only a file there")
        data = reading.read(MAX_REPORT_BYTES + 1)
    lines = data[:MAX_REPORT_BYTES].decode("utf-8", "replace").splitlines()
    return [line for line in lines if line.strip()]


def merged(clone: Clone) -> list[str]:
    """The paths merge-files did, as it listed them."""
    path = clone.transfer / "out" / MERGED_FILE
    if path.is_symlink() or not path.is_file():
        return []
    return path.read_text(encoding="utf-8", errors="replace").split("\n")


def outbound_bundle(clone: Clone) -> Path | None:
    """The agent's branches as the helper bundled them, checked to be a
    plain file of a sensible size; None when it had none to bundle. Read
    after the helper has exited: nothing else writes its folder."""
    path = clone.transfer / "out" / OUTBOUND_BUNDLE
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(found.st_mode):
        raise AgboxError(f"{path} is not a file; agbox fetches only from a file")
    if found.st_size > MAX_BUNDLE_BYTES:
        raise AgboxError(
            f"the sandbox's branches came to {found.st_size // 2**20} MiB, more "
            f"than the {MAX_BUNDLE_BYTES // 2**30} GiB agbox fetches; push them "
            "instead, or remove what makes them that big"
        )
    return path


def drop_fetched(clone: Clone) -> list[str]:
    """`agbox pull --prune` when the sandbox has nothing of its own: every
    refs/remotes/agbox/<branch> (or its added project's prefix) goes.
    Returns the branches dropped."""
    prefix = f"refs/remotes/{clone.namespace}/"
    listed = _run_git(clone.root, ["for-each-ref", "--format=%(refname)", prefix])
    if listed.returncode != 0:
        raise AgboxError(f"listing {prefix}* failed: {listed.stderr.strip()}")
    refs = [r for r in listed.stdout.splitlines() if r.startswith(prefix)]
    if refs:
        result = _run_git(
            clone.root,
            ["update-ref", "--stdin"],
            "".join(f"delete {r}\n" for r in refs),
        )
        if result.returncode != 0:
            raise AgboxError(f"dropping {prefix}* failed: {result.stderr.strip()}")
    return [r.removeprefix("refs/remotes/") for r in refs]


def fetch(clone: Clone, bundle: Path, prune: bool) -> str:
    """Fetch the agent's branches from `bundle` into the folder's repository,
    as refs/remotes/agbox/<branch> (or its added project's prefix): no tags,
    no submodules, every object checked. Returns git's account of what
    changed."""
    args = [
        "-c",
        "transfer.fsckObjects=true",
        "-c",
        "fetch.fsckObjects=true",
        "fetch",
        "--no-tags",
        "--no-recurse-submodules",
        "--no-write-fetch-head",
        *(["--prune"] if prune else []),
        str(bundle),
        f"+refs/heads/*:refs/remotes/{clone.namespace}/*",
    ]
    result = _run_git(clone.root, args)
    if result.returncode != 0:
        raise AgboxError(
            "fetching the sandbox's branches failed: "
            + (result.stderr.strip() or f"git exited with {result.returncode}")
        )
    return result.stderr.strip()


def _fresh(path: Path) -> Path:
    """An empty folder at `path`, made anew: never one reached through a link."""
    if path.is_symlink():
        raise ConfigError(f"{path} is a symbolic link; remove it and start again")
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(mode=0o700, parents=True)
    return path


def _write(path: Path, text: str) -> None:
    with path.open("x", encoding="utf-8") as handle:
        handle.write(text)


def git(where: Path, *args: str) -> str | None:
    """git's answer there; None when it fails."""
    return _git(where, *args)


def _git(where: Path, *args: str) -> str | None:
    result = _run_git(where, list(args))
    return result.stdout.strip() if result.returncode == 0 else None


def _run_git(
    where: Path, args: Iterable[str], stdin: str | None = None
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", "-C", str(where), *args],
            input=stdin,
            stdin=None if stdin is not None else subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        raise AgboxError(f"git is needed for the sandbox's clone ({error})") from None
