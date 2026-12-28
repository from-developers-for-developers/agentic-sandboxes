# SPDX-License-Identifier: GPL-3.0-or-later
"""What the agent changed in sandbox.copy's files and folders.

git doesn't hold those, so no commit brings the agent's work on them out.
agbox remembers what it last copied in (a hash per file, with agbox's data on
this machine): what differs from that in the clone is the agent's. A start and
`agbox push` leave an entry the agent changed as it is, and `agbox pull` shows
the changes and stores them here once you agree.

The clone's files come out as one tar archive the helper writes. It holds
whatever the agent made of it, so it is only ever read, never extracted: plain
files under the entries, and never one that is hidden from the agent, in a
git directory, or agbox's own.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import shutil
import stat
import tarfile
import tempfile
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO

from . import credentials, workspace
from .config import CONFIG_NAME, OVERRIDE_NAME, replacements
from .errors import AgboxError
from .rules import RULES_NAME

ARCHIVE_FILE = "copy.tar"
MAX_ARCHIVE_BYTES = 4 * 2**30
MAX_FILES = 200_000
# A file up to this size is compared line by line for `d`.
MAX_DIFF_BYTES = 256 * 1024
# Saved next to a file you changed too.
BESIDE = ".agbox"

NEW = "new"
CHANGED = "changed"
DELETED = "deleted"

# {entry: {file: sha256}}: what the clone and this machine last agreed on.
Base = dict[str, dict[str, str]]


@dataclass(frozen=True)
class Change:
    path: str  # relative to the folder
    kind: str  # NEW, CHANGED or DELETED
    size: int = 0
    # What this machine's file must still be to be replaced or deleted; None:
    # there must be none.
    expected: str | None = None
    yours_too: bool = False  # you changed it as well: yours is never replaced


@dataclass
class Changes:
    """The agent's changes in one clone, and the archive they are in."""

    clone: workspace.Clone
    archive: Path | None = None
    found: list[Change] = field(default_factory=list)
    by_entry: dict[str, list[Change]] = field(default_factory=dict)
    left_out: list[str] = field(default_factory=list)  # never stored, and why
    now: Base = field(default_factory=dict)  # the clone's files

    @property
    def changed_entries(self) -> list[str]:
        """The entries a copy from here would lose something of. A file the
        agent only deleted is there again after one: nothing lost."""
        return [
            entry
            for entry, changes in self.by_entry.items()
            if any(change.kind != DELETED for change in changes)
        ]


# ---- what was copied in last


def _base_file(clone: workspace.Clone) -> Path:
    name = f"copied-{clone.folder.folder_id}" if clone.name else "copied"
    return workspace.folder(clone.sandbox) / f"{name}.json"


def base(clone: workspace.Clone) -> Base:
    try:
        data = json.loads(_base_file(clone).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _remember(clone: workspace.Clone, entries: Base) -> None:
    text = json.dumps({**base(clone), **entries}, sort_keys=True)
    credentials.write_private(_base_file(clone), text)


def remember_sent(clone: workspace.Clone, entries: Iterable[str]) -> None:
    """After the helper copied `entries` in: the clone has these files now."""
    sent = clone.transfer / "in" / workspace.COPY_DIR
    found: Base = {}
    for entry in entries:
        source = sent / entry
        files = [source] if source.is_file() else sorted(source.rglob("*"))
        found[entry] = {
            path.relative_to(sent).as_posix(): _sha(path)
            for path in files
            if path.is_file()
        }
    if found:
        _remember(clone, found)


def _sha(path: Path) -> str:
    with path.open("rb") as reading:
        return _hash(reading)


def _hash(reading: IO[bytes]) -> str:
    digest = hashlib.sha256()
    while block := reading.read(2**20):
        digest.update(block)
    return digest.hexdigest()


# ---- what the clone has


def prepare(clone: workspace.Clone) -> None:
    """Ask the helper (EXPORT_FILES) for the entries."""
    workspace.prepare_inbound(clone, clone.root, git=False, files=False)
    path = clone.transfer / "in" / workspace.COPY_LIST
    path.write_text("".join(f"{entry}\n" for entry in clone.folder.copy))


def read(clone: workspace.Clone) -> Changes:
    """What the agent changed, from the archive the helper left."""
    changes = Changes(clone)
    path = clone.transfer / "out" / ARCHIVE_FILE
    present: set[str] = set()  # there, but nothing agbox stores
    sizes: dict[str, int] = {}
    hashes: dict[str, str] = {}
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        found = None
    if found is not None:
        if not stat.S_ISREG(found.st_mode):
            raise AgboxError(f"{path} is not a file; agbox reads only a file there")
        if found.st_size > MAX_ARCHIVE_BYTES:
            raise AgboxError(
                f"sandbox.copy's files came to {found.st_size // 2**20} MiB in the "
                f"sandbox, more than the {MAX_ARCHIVE_BYTES // 2**30} GiB agbox reads"
            )
        changes.archive = path
        _read_archive(clone, path, hashes, sizes, present)
    _leave_out(clone, hashes, present, changes.left_out)
    before = base(clone)
    for entry in clone.folder.copy:
        now = {rel: sha for rel, sha in hashes.items() if _in(rel, entry)}
        changes.now[entry] = now
        changes.by_entry[entry] = _compare(
            clone.root, before.get(entry, {}), now, sizes, present
        )
    seen: set[str] = set()  # entries can overlap
    for change in (c for some in changes.by_entry.values() for c in some):
        if change.path not in seen:
            seen.add(change.path)
            changes.found.append(change)
    return changes


def _read_archive(
    clone: workspace.Clone,
    path: Path,
    hashes: dict[str, str],
    sizes: dict[str, int],
    present: set[str],
) -> None:
    try:
        with tarfile.open(path, "r:") as archive:
            for count, member in enumerate(archive):
                if count > MAX_FILES:
                    raise AgboxError(
                        f"sandbox.copy holds over {MAX_FILES} files in the sandbox"
                    )
                rel = _name(member)
                if member.isdir() or not any(_in(rel, e) for e in clone.folder.copy):
                    continue
                content = archive.extractfile(member) if member.isreg() else None
                if content is None or not _plain(rel):
                    present.add(rel)
                    continue
                hashes[rel] = _hash(content)
                sizes[rel] = member.size
    except (tarfile.TarError, OSError, EOFError, ValueError) as error:
        raise AgboxError(
            f"could not read sandbox.copy's files from the sandbox ({error})"
        ) from None


def _name(member: tarfile.TarInfo) -> str:
    return member.name.removeprefix("./")


def _in(rel: str, entry: str) -> bool:
    return rel == entry or rel.startswith(f"{entry}/")


def _plain(rel: str) -> bool:
    """A relative path that stays inside, with nothing in it a terminal or a
    file system could read as something else."""
    parts = rel.split("/")
    return (
        not any(part in ("", ".", "..") for part in parts)
        and "\\" not in rel
        and not any(unicodedata.category(c)[0] == "C" for c in rel)
    )


def _leave_out(
    clone: workspace.Clone,
    hashes: dict[str, str],
    present: set[str],
    left_out: list[str],
) -> None:
    """Take out of `hashes` what never comes here."""
    config = clone.folder
    files = [*hashes, *base_files(clone)]
    folders = {str(p) for f in files for p in PurePosixPath(f).parents} - {"."}
    covered = workspace.hidden_in(clone, files, sorted(folders))
    replaced = {
        path.relative_to(config.root).as_posix()
        for path in replacements(config)
        if config.root in path.parents
    }
    hiding = (set(covered[0]) | replaced, covered[1])
    tracked = workspace.held(config.root, config.copy)
    settings = {
        name.casefold()
        for name in (
            CONFIG_NAME,
            OVERRIDE_NAME,
            config.settings_name,
            config.local_name,
            RULES_NAME,
        )
    }
    for rel in sorted({*hashes, *present}):
        parts = [part.casefold() for part in rel.split("/")]
        if workspace.is_covered(rel, *hiding):
            why = None  # its empty stand-in in the clone, mostly
        elif rel in tracked:
            why = None  # git's: the agent's commits bring it
        elif ".git" in parts:
            why = "in a git directory"
        elif parts[-1] in settings:
            why = "agbox's own"
        elif rel in present:
            why = "a link, or a name or kind agbox doesn't store"
        else:
            continue
        if rel in hashes:
            del hashes[rel]
            present.add(rel)
        if why is not None and why != "in a git directory":
            left_out.append(f"{rel}: {why}")
        elif why is not None:
            top = "/".join(rel.split("/")[: parts.index(".git") + 1])
            if f"{top}: {why}" not in left_out:
                left_out.append(f"{top}: {why}")


def base_files(clone: workspace.Clone) -> list[str]:
    return [rel for files in base(clone).values() for rel in files]


def _compare(
    root: Path,
    before: dict[str, str],
    now: dict[str, str],
    sizes: dict[str, int],
    present: set[str],
) -> list[Change]:
    found = []
    for rel in sorted({*before, *now}):
        was, is_ = before.get(rel), now.get(rel)
        if was == is_ or rel in present:
            continue
        here = _here(root, rel)
        if is_ is None:
            if here is not None:  # else gone on both sides
                too = here != was
                found.append(Change(rel, DELETED, expected=was, yours_too=too))
        elif here != is_:
            kind = NEW if here is None else CHANGED
            too = here is not None and here != was
            found.append(Change(rel, kind, sizes[rel], here, too))
    return found


def _here(root: Path, rel: str) -> str | None:
    """The hash of this machine's file; None: none. Something else there (a
    folder, a link, a path through one) has none a file's could match."""
    path = root / rel
    for step in path.parents:
        if step == root:
            break
        if step.is_symlink():
            return "a link"
    try:
        found = path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return None
    return _sha(path) if stat.S_ISREG(found.st_mode) else "not a file"


# ---- storing them


def keep(changes: Changes, folder: Path) -> None:
    """Move the archive to `folder`, out of the next helper run's way."""
    if changes.archive is not None:
        target = folder / f"{changes.clone.volume}.tar"
        shutil.move(changes.archive, target)
        changes.archive = target


def difference(changes: Changes, change: Change) -> list[str]:
    """What the agent changed in a file, as a unified diff's lines."""
    old = b""
    path = changes.clone.root / change.path
    if change.kind != NEW and _here(changes.clone.root, change.path):
        if path.is_symlink() or not path.is_file():
            return ["(not a file here)"]
        old = path.read_bytes()
    new = b"" if change.kind == DELETED else _content(changes, change.path)
    if max(len(old), len(new)) > MAX_DIFF_BYTES or b"\0" in old + new:
        return ["(too big, or not text)"]
    return [
        line.rstrip("\n")
        for line in difflib.unified_diff(
            old.decode("utf-8", "replace").splitlines(),
            new.decode("utf-8", "replace").splitlines(),
            f"here/{change.path}",
            f"sandbox/{change.path}",
            lineterm="",
        )
    ]


def _content(changes: Changes, rel: str) -> bytes:
    """A file of the archive, the last of its name (as its hash was)."""
    assert changes.archive is not None
    with tarfile.open(changes.archive, "r:") as archive:
        for member in reversed(archive.getmembers()):
            if _name(member) == rel and member.isreg():
                content = archive.extractfile(member)
                assert content is not None
                return content.read()
    raise AgboxError(f"{rel} is not in what the sandbox sent")


def store(changes: Changes, chosen: Iterable[Change]) -> list[str]:
    """Write the changes `chosen` here, deletions among them. A file you
    changed as well, now or since you were asked, is kept and the agent's
    saved next to it. What isn't chosen stays the agent's change, asked about
    again; a file it deleted and you keep goes in again. Returns lines for
    you."""
    picked = {change.path for change in chosen}
    root = changes.clone.root
    told = []
    # Not here: still the agent's alone.
    failed = {
        c.path for c in changes.found if c.path not in picked and c.kind != DELETED
    }
    for change in changes.found:
        if change.path not in picked:
            continue
        try:
            if change.kind == DELETED:
                if _here(root, change.path) == change.expected:
                    (root / change.path).unlink()
                else:
                    told.append(f"{change.path}: you changed it; kept")
                continue
            content = _content(changes, change.path)
            if change.yours_too or _here(root, change.path) != change.expected:
                name = _beside(root, change.path)
                _put(root, name, content)
                told.append(f"{change.path}: yours is kept; the agent's is {name}")
            else:
                _put(root, change.path, content)
        except (OSError, AgboxError) as error:
            failed.add(change.path)
            told.append(f"{change.path}: not stored ({error})")
    # The clone's files are known here now, but for those left out.
    before = base(changes.clone)
    _remember(
        changes.clone,
        {
            entry: {
                **{r: s for r, s in now.items() if r not in failed},
                **{r: s for r, s in before.get(entry, {}).items() if r in failed},
            }
            for entry, now in changes.now.items()
        },
    )
    return told


def _beside(root: Path, rel: str) -> str:
    name, number = f"{rel}{BESIDE}", 2
    while os.path.lexists(root / name):
        name, number = f"{rel}{BESIDE}-{number}", number + 1
    return name


def _put(root: Path, rel: str, content: bytes) -> None:
    """Write a file of the folder whole or not at all, through no link, and
    never one that can be run unless it already could."""
    target = root / rel
    step = root
    for part in PurePosixPath(rel).parts[:-1]:
        step = step / part
        if step.is_symlink():
            raise AgboxError(f"{step} is a symbolic link")
        step.mkdir(exist_ok=True)
    mode = 0o644
    if os.path.lexists(target):
        found = target.lstat()
        if not stat.S_ISREG(found.st_mode):
            raise AgboxError("not a file here")
        mode = stat.S_IMODE(found.st_mode)
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, prefix=".agbox-")
    try:
        with os.fdopen(descriptor, "wb") as writing:
            writing.write(content)
        Path(temporary).chmod(mode)
        Path(temporary).replace(target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
