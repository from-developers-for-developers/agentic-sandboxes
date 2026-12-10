# SPDX-License-Identifier: GPL-3.0-or-later
"""Find the files and folders the agent must not see.

Patterns follow a small subset of .gitignore: without "/" a pattern matches a
name at any depth, with "/" it matches the path from the project root, and a
trailing "/" matches folders only. Matches are found again on every start, so
a new file that matches is hidden from the next session on. In a folder that
ignores case (macOS), so does matching: `.env` hides `.ENV`, `secrets/` hides
`Secrets/`, since the agent could open them under either name.
"""

from __future__ import annotations

import fnmatch
import functools
import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from . import spellings

# Third-party code and git data: not where your secrets live, and slow to search.
# (.agbox: where agbox kept generated files in the folder before 2026-12-04.)
# Moving a hidden file into one of them is caught by hiddenguard.
SKIP_DIRS = {".git", "node_modules", "vendor", ".agbox", ".tox", ".nox"}
# A Python virtual environment or a conda environment, whatever its name:
# installed packages, such as pip's own bundle of public certificates.
ENVIRONMENT_MARKERS = ("pyvenv.cfg", "conda-meta")


def skipped(folder: Path) -> bool:
    """Whether `hidden` leaves this folder unsearched."""
    if folder.name in SKIP_DIRS:
        return True
    return any((folder / marker).exists() for marker in ENVIRONMENT_MARKERS)


def third_party(folder: Path) -> bool:
    """A folder of installed code, which can be hidden as a whole."""
    return folder.name != ".git" and skipped(folder)


@dataclass(frozen=True)
class _Rule:
    pattern: str
    anchored: bool
    dir_only: bool
    fold: bool = False

    def matches(self, rel: str, name: str, is_dir: bool) -> bool:
        if self.dir_only and not is_dir:
            return False
        text = rel if self.anchored else name
        if self.fold:
            return fnmatch.fnmatchcase(text.casefold(), self.pattern.casefold())
        return fnmatch.fnmatchcase(text, self.pattern)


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


# While a start runs, one walk of the folder serves every step: it can take
# seconds on a big project, and what is mounted, approved and recorded must be
# the same list, not four walks that could differ.
_snapshot: dict[tuple[Path, tuple[str, ...]], tuple[list[Path], list[Path]]] | None = (
    None
)

F = TypeVar("F", bound=Callable[..., Any])


def snapshotted(function: F) -> F:
    """Run `function` with one walk per set of patterns: `resolve` remembers
    its answer until the function returns."""

    @functools.wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        global _snapshot
        if _snapshot is not None:  # already inside one
            return function(*args, **kwargs)
        _snapshot = {}
        try:
            return function(*args, **kwargs)
        finally:
            _snapshot = None

    return wrapper  # type: ignore[return-value]


def resolve(root: Path, patterns: Iterable[str]) -> tuple[list[Path], list[Path]]:
    """Return (files, folders) under root that match, as absolute paths."""
    patterns = list(patterns)
    if _snapshot is None:
        return _walk(root, patterns)
    key = (root, tuple(patterns))
    if key not in _snapshot:
        _snapshot[key] = _walk(root, patterns)
    files, dirs = _snapshot[key]
    return list(files), list(dirs)


def _walk(root: Path, patterns: list[str]) -> tuple[list[Path], list[Path]]:
    rules = _rules(patterns, fold=spellings.case_insensitive(root))
    files: list[Path] = []
    dirs: list[Path] = []
    if not rules:
        return files, dirs
    for dirpath, dirnames, filenames in os.walk(root):
        base = Path(dirpath)
        # An environment is recognised from its own listing: no stat per folder.
        if base != root and ("pyvenv.cfg" in filenames or "conda-meta" in dirnames):
            dirnames[:] = []
            continue
        rel_base = base.relative_to(root)
        kept = []
        for name in sorted(dirnames):
            if name == ".git" or name == ".agbox":
                continue
            rel = (rel_base / name).as_posix()
            # Installed code can be hidden whole (`.venv/`), never searched inside.
            if any(rule.matches(rel, name, True) for rule in rules):
                dirs.append(base / name)
            elif name in SKIP_DIRS:
                continue
            else:
                kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            rel = (rel_base / name).as_posix()
            if any(rule.matches(rel, name, False) for rule in rules):
                files.append(base / name)
    return files, dirs
