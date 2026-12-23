# SPDX-License-Identifier: GPL-3.0-or-later
"""Hidden files stay hidden when the agent moves them.

`hidden` is matched by path on every start, and some folders are not
searched (third-party code, git data). The agent can't read a hidden file,
but it can rename a folder that holds one, into `node_modules` or to a name
no pattern matches, and the next start would show it. So agbox remembers,
out of the sandbox's reach, the device and inode of every file and folder it
covered; at the next start, one that is no longer covered but still in the
folder stops the start. A deleted one is forgotten. Changing `hidden` or
`replace` (which you approve), or `agbox approve`, takes what is covered now
as the new baseline.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable
from pathlib import Path

from . import progress
from .config import Config, ConfigError

STATE_NAME = "hidden.json"


def _patterns(config: Config) -> str:
    """What decides the covered set, apart from the folder's layout."""
    text = json.dumps([config.hidden, sorted(config.replace.items())])
    if config.projects:  # alone, as it always was: a baseline stays valid
        text = json.dumps(
            [[str(f.root), f.hidden, sorted(f.replace.items())] for f in config.folders]
        )
    return hashlib.sha256(text.encode()).hexdigest()


def _identity(path: Path) -> tuple[int, int] | None:
    try:
        info = path.lstat()
    except OSError:
        return None
    return info.st_dev, info.st_ino


def _snapshot(root: Path, covered: Iterable[Path]) -> list[dict]:
    entries = []
    for path in sorted(set(covered)):
        identity = _identity(path)
        if identity is None:
            continue
        rel = os.path.relpath(path, root)
        entries.append({"path": rel, "dev": identity[0], "ino": identity[1]})
    return entries


def _read(store: Path) -> dict:
    try:
        data = json.loads((store / STATE_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save(config: Config, store: Path, covered: Iterable[Path]) -> None:
    """Remember what is covered now, for this folder."""
    data = _read(store)
    data[str(config.root)] = {
        "patterns": _patterns(config),
        "covered": _snapshot(config.root, covered),
    }
    store.mkdir(parents=True, exist_ok=True)
    (store / STATE_NAME).write_text(json.dumps(data, indent=1), encoding="utf-8")


class _UnreliableListingError(Exception):
    """A folder's listing gave an inode other than its entry's own."""


def _find(root: Path, wanted: set[tuple[int, int]]) -> dict[tuple[int, int], Path]:
    """Where these files and folders are now, searching the whole folder:
    the folders `hidden` skips (node_modules, .git, …) included."""
    try:
        return _find_listed(root, wanted)
    except _UnreliableListingError:
        return _find_stated(root, wanted)


def _find_listed(
    root: Path, wanted: set[tuple[int, int]]
) -> dict[tuple[int, int], Path]:
    """_find by the inode each folder's listing gives, without a stat per
    entry: a big folder (node_modules) has a million. A match is confirmed
    by lstat. Every subfolder and one other entry of each folder are checked
    against lstat; a listing that disagrees (some filesystems, a mount point)
    raises _UnreliableListingError."""
    inodes = {ino for _, ino in wanted}
    found: dict[tuple[int, int], Path] = {}
    folders = [str(root)]
    while folders and len(found) < len(wanted):
        try:
            with os.scandir(folders.pop()) as listing:
                entries = list(listing)
        except OSError:
            continue  # gone or unreadable: os.walk skipped it too
        checked = False
        for entry in entries:
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                is_dir = False
            if is_dir or not checked or entry.inode() in inodes:
                identity = _identity(Path(entry.path))
                if identity is None:
                    continue
                if identity[1] != entry.inode():
                    raise _UnreliableListingError
                checked = checked or not is_dir
                if identity in wanted:
                    found[identity] = Path(entry.path)
            if is_dir:
                folders.append(entry.path)
    return found


def _find_stated(
    root: Path, wanted: set[tuple[int, int]]
) -> dict[tuple[int, int], Path]:
    """_find by an lstat of every entry."""
    found: dict[tuple[int, int], Path] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in [*dirnames, *filenames]:
            path = Path(dirpath) / name
            identity = _identity(path)
            if identity in wanted:
                found[identity] = path
        if len(found) == len(wanted):
            break
    return found


def check(config: Config, store: Path, covered: Iterable[Path]) -> None:
    """Refuse to start when something covered last time is still in the
    folder but no longer covered: it was moved where agbox doesn't hide it."""
    state = _read(store).get(str(config.root))
    if not isinstance(state, dict) or state.get("patterns") != _patterns(config):
        return  # first start, or settings you approved changed what is covered
    now = {_identity(p) for p in covered}
    missing = {
        (entry["dev"], entry["ino"]): entry["path"]
        for entry in state.get("covered", [])
        if isinstance(entry, dict) and (entry.get("dev"), entry.get("ino")) not in now
    }
    if not missing:
        return
    progress.note(
        f"{len(missing)} hidden last time no longer hidden (deleted, rewritten "
        "or moved): searching every folder for them"
    )
    moved: dict[tuple[int, int], Path] = {}
    for folder in config.folders:  # an added project's too
        moved.update(_find(folder.root, set(missing) - set(moved)))
    if not moved:
        return  # deleted: nothing left to hide
    lines = [
        f"  {missing[identity]} -> {os.path.relpath(path, config.root)}"
        for identity, path in sorted(moved.items(), key=lambda item: str(item[1]))
    ]
    raise ConfigError(
        "not started: what agbox hid last time was moved where it would be "
        "visible:\n" + "\n".join(lines) + "\nMove it back, cover its new place "
        "in `security.hidden`, or, if you moved it yourself and it may be seen, run "
        "`agbox approve`"
    )
