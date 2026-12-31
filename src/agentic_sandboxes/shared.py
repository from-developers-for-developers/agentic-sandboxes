# SPDX-License-Identifier: GPL-3.0-or-later
"""The folder you exchange files with the sandbox in (Config.shared).

`.agbox/shared` in every project, `files` in your personal sandbox: git
ignores it, and it is there on both sides, each its own copy. Its files cross
one by one, never the folder as a whole: yours go in where the agent didn't
change the same file, and what you deleted goes there too while the agent
left it as it was. The agent's come out as sandbox.copy's do (copied.py): as
you choose or, with `sandbox.shared: live`, by themselves (`take_in`).
"""

from __future__ import annotations

import subprocess
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from . import copied, workspace
from .config import ConfigError, replacements, write_in_folder
from .errors import AgboxError
from .workspace import Clone

# In live mode: the most the sandbox's folder may hold, and this machine's.
MAX_LIVE_BYTES = 2**30
MAX_HERE_BYTES = 2 * 2**30
# macOS's own litter, of no use in the sandbox.
LITTER = (".DS_Store",)


def make(clone: Clone) -> None:
    """The folder here, and git leaving it out whatever .gitignore says. Not
    where your global settings are used: nothing is written in the folder
    then, but one you make is exchanged."""
    config = clone.folder
    if config.is_global:
        return
    step = config.root
    for part in Path(config.shared).parts:
        step = step / part
        if step.is_symlink():
            raise ConfigError(
                f"{step} is a symbolic link; agbox exchanges files only in a real "
                "folder: remove it and start again"
            )
        step.mkdir(exist_ok=True)
    if _ignored_by(config.root, config.shared) is not None:
        return
    where = workspace.git(config.root, "rev-parse", "--git-path", "info/exclude")
    if not where:
        return
    path = config.root / where
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        _add_line(path, f"/{config.shared}/")
    except (ConfigError, OSError):
        return  # a link of yours, or no right to write: `agbox init` adds it


def add_to_gitignore(root: Path, shared: str) -> bool:
    """The folder in .gitignore, for everyone who clones the project, unless a
    .gitignore has it already; whether it was added."""
    source = _ignored_by(root, shared)
    if source is not None and source.rsplit("/", 1)[-1] == ".gitignore":
        return False
    _add_line(root / ".gitignore", f"/{shared}/", "# agbox: files exchanged with it")
    return True


def _ignored_by(root: Path, shared: str) -> str | None:
    """The file whose pattern makes git ignore what is in the folder."""
    found = workspace.git(root, "check-ignore", "-v", "--no-index", f"{shared}/x")
    if not found:
        return None
    source, _, pattern = found.split("\t", 1)[0].split(":", 2)
    return None if pattern.startswith("!") else source


def _add_line(path: Path, line: str, comment: str | None = None) -> None:
    text = path.read_text(encoding="utf-8") if path.is_file() else ""
    if line in text.splitlines():
        return
    lead = "\n" if text and not text.endswith("\n") else ""
    if comment:
        lead += ("\n" if text else "") + f"{comment}\n"
    write_in_folder(path, f"{lead}{line}\n", append=True)


def here(clone: Clone) -> dict[str, Path]:
    """Your files in the folder that may go in: regular ones, no link, none
    `hidden` matches or git holds (your commits bring those)."""
    config = clone.folder
    source = config.root / config.shared
    if not source.is_dir():
        return {}
    workspace.no_link_on_the_way(config.root, source, config.shared)
    files, folders = workspace.listing(config.root, source)
    hidden_files, hidden_dirs = workspace.hidden_in(clone, files, folders)
    replaced = {
        path.relative_to(config.root).as_posix()
        for path in replacements(config)
        if config.root in path.parents
    }
    hiding = (set(hidden_files) | replaced, hidden_dirs)
    tracked = workspace.held(config.root, [config.shared])
    return {
        rel: config.root / rel
        for rel in sorted(files)
        if not workspace.is_covered(rel, *hiding)
        and rel not in tracked
        and rel.rsplit("/", 1)[-1] not in LITTER
        and copied.plain(rel)
    }


def unused(clone: Clone) -> bool:
    """Whether nothing of yours is there, nor was at the last exchange: a
    start has nothing to send or delete."""
    return not copied.base(clone).get(clone.folder.shared) and not here(clone)


# ---- yours, in


@dataclass
class Outgoing:
    """What goes into one clone, each file with the hash the clone's must
    still have to be replaced or deleted (None: there must be none)."""

    send: dict[str, str | None] = field(default_factory=dict)
    remove: dict[str, str] = field(default_factory=dict)
    # You and the agent both changed these: neither is touched.
    both: list[str] = field(default_factory=list)
    # What both sides have now, once this is sent.
    agreed: dict[str, str] = field(default_factory=dict)


def outgoing(changes: copied.Changes, again: bool, force: bool = False) -> Outgoing:
    """What of yours the clone needs. again: a file the agent deleted and you
    kept goes in again; force: yours replaces what the agent changed."""
    clone = changes.clone
    shared = clone.folder.shared
    before = copied.base(clone).get(shared, {})
    now = changes.now.get(shared, {})
    found = Outgoing(agreed=dict(before))
    files = here(clone)
    for rel, path in files.items():
        if rel in changes.present:
            continue  # not a plain file there: the agent's to sort out
        sha, was, theirs = copied.hash_of(path), before.get(rel), now.get(rel)
        if theirs == sha:
            found.agreed[rel] = sha
        elif theirs is None:
            if again or was != sha:
                found.send[rel] = None
        elif theirs == was or force:
            found.send[rel] = theirs
        else:
            found.both.append(rel)
    for rel, was in before.items():
        if rel in files or copied.hash_here(clone.root, rel) is not None:
            continue
        if now.get(rel) == was:
            found.remove[rel] = was
        elif rel not in now:
            found.agreed.pop(rel, None)  # gone on both sides
    return found


def prepare(clone: Clone, going: Outgoing) -> dict[str, str]:
    """Write what the helper (MERGE_FILES) takes in; the hash of each file as
    it was copied, which is what the clone gets."""
    workspace.prepare_inbound(clone, clone.root, git=False, files=False)
    inbound = clone.transfer / "in"
    sending: dict[str, str] = {}
    for rel in going.send:
        target = inbound / workspace.COPY_DIR / rel
        workspace.copy_file(clone.root / rel, target)
        sending[rel] = copied.hash_of(target)
    (inbound / workspace.MERGE_FILE).write_text(
        "".join(f"{going.send[rel] or '-'} {rel}\n" for rel in sending),
        encoding="utf-8",
    )
    (inbound / workspace.REMOVE_FILE).write_text(
        "".join(f"{was} {rel}\n" for rel, was in going.remove.items()),
        encoding="utf-8",
    )
    return sending


def remember(clone: Clone, going: Outgoing, sending: dict[str, str]) -> None:
    """After the helper: what both sides have now. A file the agent changed
    meanwhile was left alone, and isn't among those done."""
    done = set(workspace.merged(clone))
    agreed = dict(going.agreed)
    agreed.update({rel: sha for rel, sha in sending.items() if rel in done})
    for rel in going.remove:
        if rel in done:
            agreed.pop(rel, None)
    copied.remember(clone, {clone.folder.shared: agreed})


# ---- the agent's, out by themselves (sandbox.shared: live)


def take_in(changes: copied.Changes) -> list[str]:
    """Store what the agent made or changed in the folder, without asking. A
    file you changed too is kept, and the agent's saved next to it. Left for
    `agbox pull` to ask about, and still in `changes`: what it deleted, names
    starting with a dot (settings some program may read), and everything when
    it is over MAX_LIVE_BYTES. Returns lines for you."""
    clone = changes.clone
    shared = clone.folder.shared
    mine = changes.by_entry.get(shared, [])
    picked = [c for c in mine if c.kind != copied.DELETED and not _dotted(c, shared)]
    if sum(c.size for c in picked) > MAX_LIVE_BYTES:
        return [
            f"the agent's files in {shared} are too big to cross by themselves; "
            "`agbox pull` asks about them"
        ]
    if picked:
        have = sum(path.stat().st_size for path in here(clone).values())
        if have + sum(c.size for c in picked) > MAX_HERE_BYTES:
            raise AgboxError(
                f"{shared} would hold over {MAX_HERE_BYTES // 2**30} GiB here: take "
                "files out of it"
            )
    only = copied.Changes(
        clone,
        archive=changes.archive,
        found=mine,
        by_entry={shared: mine},
        now={shared: changes.now.get(shared, {})},
    )
    before = copied.base(clone).get(shared, {})
    told = copied.store(only, picked, mark=_quarantine, runnable=False)
    # What it deleted stays known, so that it isn't sent in again at once.
    gone = {c.path: before[c.path] for c in mine if c.path not in only.now[shared]}
    if gone:
        copied.remember(clone, {shared: {**copied.base(clone)[shared], **gone}})
    taken = {c.path for c in picked}
    changes.by_entry[shared] = [c for c in mine if c.path not in taken]
    changes.found = [c for c in changes.found if c.path not in taken]
    return told


def _dotted(change: copied.Change, shared: str) -> bool:
    inside = change.path.removeprefix(f"{shared}/")
    return any(part.startswith(".") for part in inside.split("/"))


def _quarantine(path: Path) -> None:
    """macOS: marked as a download is, so the system asks before it opens a
    program among them. Best effort."""
    if sys.platform != "darwin":
        return
    value = f"0081;{int(time.time()):08x};agbox;"
    subprocess.run(
        ["/usr/bin/xattr", "-w", "com.apple.quarantine", value, str(path)],
        capture_output=True,
        check=False,
    )


def signature(clones: Iterable[Clone]) -> list[tuple[str, int, int]]:
    """What your files look like, cheaply: a change of it is worth a look."""
    found = []
    for clone in clones:
        for path in here(clone).values():
            try:
                stat = path.stat()
            except OSError:
                continue
            found.append((str(path), stat.st_size, stat.st_mtime_ns))
    return found
