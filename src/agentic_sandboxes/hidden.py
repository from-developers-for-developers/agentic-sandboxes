# SPDX-License-Identifier: GPL-3.0-or-later
"""Find the files and folders the agent must not see.

Patterns follow a small subset of .gitignore: without "/" a pattern matches a
name at any depth, with "/" it matches the path from the project root, and a
trailing "/" matches folders only. Matched in the sandbox's clone by the
files git holds (`match`), letter case and all: the clone's disk tells `.ENV`
from `.env`. Third-party code (`node_modules`, a Python environment) can be
hidden whole, and is never searched inside.

`resolve` walks a folder of this machine instead: the build context of your
own Dockerfile, which holds files git doesn't. On a disk that ignores case
(macOS) it ignores case too, since the build could open a file under either
name.
"""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from . import progress
from .errors import ConfigError

# Third-party code and git data: not where your secrets live, and slow to search.
SKIP_DIRS = {".git", "node_modules", "vendor", ".tox", ".nox"}
# Never hidden whole, but searched: it holds the shared folder (config.SHARED).
_AGBOX = ".agbox"
# A Python virtual environment or a conda environment, whatever its name:
# installed packages, such as pip's own bundle of public certificates.
ENVIRONMENT_FILE = "pyvenv.cfg"
ENVIRONMENT_DIR = "conda-meta"


def skipped(folder: Path) -> bool:
    """Whether `hidden` leaves this folder of this machine unsearched."""
    if folder.name in SKIP_DIRS:
        return True
    return any((folder / m).exists() for m in (ENVIRONMENT_FILE, ENVIRONMENT_DIR))


@dataclass(frozen=True)
class _Rule:
    pattern: str
    anchored: bool
    dir_only: bool
    fold: bool = False

    def __post_init__(self) -> None:
        pattern = self.pattern.casefold() if self.fold else self.pattern
        object.__setattr__(self, "_match", re.compile(fnmatch.translate(pattern)).match)

    def matches(self, rel: str, name: str, is_dir: bool) -> bool:
        if self.dir_only and not is_dir:
            return False
        text = rel if self.anchored else name
        return self._match(text.casefold() if self.fold else text) is not None  # type: ignore[attr-defined]


def _rules(patterns: Iterable[str], fold: bool = False) -> list[_Rule]:
    rules = []
    for raw in patterns:
        text = raw.strip()
        if not text:
            continue
        dir_only = text.endswith("/")
        core = text.rstrip("/")
        anchored = "/" in core
        core = core.lstrip("/")
        if core:
            rules.append(_Rule(core, anchored, dir_only, fold))
    return rules


def _decide(
    rules: list[_Rule],
    prefix: str,
    dirnames: Iterable[str],
    filenames: Iterable[str],
    whole: bool = False,
) -> tuple[list[str], list[str], list[str]]:
    """One folder's entries (`prefix`: its path from the root, "" or ending
    in "/"): (folders hidden, folders to search, files hidden), sorted.
    whole: third-party code is searched too."""
    hidden_dirs, kept = [], []
    for name in sorted(dirnames):
        if name == ".git":
            continue
        # Installed code can be hidden whole (`.venv/`), never searched inside.
        if name != _AGBOX and any(
            rule.matches(prefix + name, name, True) for rule in rules
        ):
            hidden_dirs.append(name)
        elif whole or name not in SKIP_DIRS:
            kept.append(name)
    hidden_files = sorted(
        n for n in filenames if any(r.matches(prefix + n, n, False) for r in rules)
    )
    return hidden_dirs, kept, hidden_files


def match(
    files: Iterable[str],
    patterns: Iterable[str],
    folders: Iterable[str] = (),
    whole: str | None = None,
) -> tuple[list[str], list[str]]:
    """(files, folders) that `patterns` hide in a tree that holds `files`
    (relative paths, "/" between parts; as `git ls-tree` lists them) and
    `folders` besides those on their way (empty ones): what `resolve` finds
    in a folder holding just those. Letter case never counts (`.env` hides
    `.ENV` too): the clone's disk tells them apart, and hiding both spellings
    is the side to err on. whole: a folder searched everywhere, third-party
    code or not, since the agent can write there: a `pyvenv.cfg` of its own
    must not keep your hidden files from being found. Relative paths, sorted."""
    rules = _rules(patterns, fold=True)
    if not rules:
        return [], []
    subdirs: dict[str, set[str]] = {}
    names: dict[str, set[str]] = {}

    def add(parts: list[str], file: str | None) -> None:
        parent = ""
        for part in parts:
            subdirs.setdefault(parent, set()).add(part)
            parent = f"{parent}/{part}" if parent else part
        subdirs.setdefault(parent, set())
        if file is not None:
            names.setdefault(parent, set()).add(file)

    for path in files:
        parts = path.split("/")
        if all(part not in ("", ".", "..") for part in parts):
            add(parts[:-1], parts[-1])
    for path in folders:
        parts = path.split("/")
        if all(part not in ("", ".", "..") for part in parts):
            add(parts, None)
    found_files: list[str] = []
    found_dirs: list[str] = []
    pending = [""]
    while pending:
        here = pending.pop()
        dirnames, filenames = subdirs.get(here, set()), names.get(here, set())
        inside = whole is not None and f"{here}/".startswith(f"{whole}/")
        if (
            not inside
            and here
            and (ENVIRONMENT_FILE in filenames or ENVIRONMENT_DIR in dirnames)
        ):
            continue  # an environment, recognised from its own listing
        prefix = f"{here}/" if here else ""
        hidden_dirs, kept, hidden_files = _decide(
            rules, prefix, dirnames, filenames, inside
        )
        found_dirs += [prefix + name for name in hidden_dirs]
        found_files += [prefix + name for name in hidden_files]
        pending += [prefix + name for name in kept]
    return sorted(found_files), sorted(found_dirs)


def case_insensitive(path: Path) -> bool:
    """Whether the filesystem holding `path` ignores case: the nearest part of
    the path with a letter in it is looked up under its other case. When the
    lookup fails for another reason than a missing name, agbox cannot tell,
    and stops (fail closed)."""
    for part in (path, *path.parents):
        swapped = part.name.swapcase()
        if swapped != part.name:
            try:
                return part.samefile(part.with_name(swapped))
            except (FileNotFoundError, NotADirectoryError):
                return False
            except OSError as error:
                raise ConfigError(
                    f"agbox cannot tell whether the disk holding {path} ignores "
                    f"case: looking up {part} under another spelling failed "
                    f"({error})"
                ) from error
    return False


def resolve(root: Path, patterns: Iterable[str]) -> tuple[list[Path], list[Path]]:
    """Return (files, folders) under root that match, as absolute paths: a
    walk of the folder on this machine."""
    patterns = list(patterns)
    with progress.step(f"searching {root} for hidden files"):
        files, dirs = _walk(root, patterns)
    progress.note(f"hidden: {len(files)} file(s), {len(dirs)} folder(s)")
    return files, dirs


def _walk(root: Path, patterns: list[str]) -> tuple[list[Path], list[Path]]:
    rules = _rules(patterns, fold=case_insensitive(root))
    files: list[Path] = []
    dirs: list[Path] = []
    if not rules:
        return files, dirs
    top = str(root)
    # Strings, not Paths, while walking: a big project has a million files, and
    # a Path is made only for the ones that match.
    for dirpath, dirnames, filenames in os.walk(top):
        if dirpath != top and (
            ENVIRONMENT_FILE in filenames or ENVIRONMENT_DIR in dirnames
        ):
            dirnames[:] = []  # an environment, recognised from its own listing
            continue
        rel_base = "" if dirpath == top else os.path.relpath(dirpath, top)
        prefix = rel_base.replace(os.sep, "/") + "/" if rel_base else ""
        hidden_dirs, kept, hidden_files = _decide(rules, prefix, dirnames, filenames)
        dirs += [Path(dirpath, name) for name in hidden_dirs]
        files += [Path(dirpath, name) for name in hidden_files]
        dirnames[:] = kept
    return files, dirs
