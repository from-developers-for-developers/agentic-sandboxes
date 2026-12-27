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

import contextlib
import fnmatch
import functools
import glob
import os
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from . import progress, spellings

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


def folder_pattern(folder: Path, root: Path) -> str:
    """The `hidden` pattern for `folder`, below `root`. Characters patterns give
    a meaning are escaped; a comma (it separates patterns in `agbox init`) or
    control character becomes `?`, which matches it."""
    escaped = glob.escape(folder.relative_to(root).as_posix())
    return "/" + re.sub(r"[,\x00-\x1f\x7f]", "?", escaped) + "/"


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


# While a start runs, one walk of the folder serves every step: it can take
# seconds on a big project, and what is mounted, approved and recorded must be
# the same list, not four walks that could differ.
_snapshot: dict[tuple[Path, tuple[str, ...]], tuple[list[Path], list[Path]]] | None = (
    None
)

F = TypeVar("F", bound=Callable[..., Any])


@contextlib.contextmanager
def snapshot() -> Iterator[None]:
    """Inside, `resolve` and the other walks remember their answer; afresh
    outside. Nested ones share the outer one."""
    global _snapshot
    if _snapshot is not None:
        yield
        return
    _snapshot = {}
    try:
        yield
    finally:
        _snapshot = None


def snapshotted(function: F) -> F:
    """Run `function` inside `snapshot()`: one walk per start, not one per step."""

    @functools.wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        with snapshot():
            return function(*args, **kwargs)

    return wrapper  # type: ignore[return-value]


def remembered(key: Any, compute: Callable[[], Any]) -> Any:
    """`compute()`, once per start inside `snapshotted`; always afresh outside."""
    if _snapshot is None:
        return compute()
    if key not in _snapshot:
        _snapshot[key] = compute()
    return _snapshot[key]


def resolve(root: Path, patterns: Iterable[str]) -> tuple[list[Path], list[Path]]:
    """Return (files, folders) under root that match, as absolute paths."""
    patterns = list(patterns)
    files, dirs = remembered(
        ("resolve", root, tuple(patterns)), lambda: _timed(root, patterns)
    )
    return list(files), list(dirs)


def _timed(root: Path, patterns: list[str]) -> tuple[list[Path], list[Path]]:
    with progress.step(f"searching {root} for hidden files"):
        files, dirs = _walk(root, patterns)
    progress.note(f"hidden: {len(files)} file(s), {len(dirs)} folder(s)")
    return files, dirs


def _walk(root: Path, patterns: list[str]) -> tuple[list[Path], list[Path]]:
    rules = _rules(patterns, fold=spellings.case_insensitive(root))
    files: list[Path] = []
    dirs: list[Path] = []
    if not rules:
        return files, dirs
    top = str(root)
    # Strings, not Paths, while walking: a big project has a million files, and
    # a Path is made only for the ones that match.
    for dirpath, dirnames, filenames in os.walk(top):
        if dirpath != top and ("pyvenv.cfg" in filenames or "conda-meta" in dirnames):
            dirnames[:] = []  # an environment, recognised from its own listing
            continue
        rel_base = "" if dirpath == top else os.path.relpath(dirpath, top)
        prefix = rel_base.replace(os.sep, "/") + "/" if rel_base else ""
        kept = []
        for name in sorted(dirnames):
            if name == ".git" or name == ".agbox":
                continue
            # Installed code can be hidden whole (`.venv/`), never searched inside.
            if any(rule.matches(prefix + name, name, True) for rule in rules):
                dirs.append(Path(dirpath, name))
            elif name not in SKIP_DIRS:
                kept.append(name)
        dirnames[:] = kept
        for name in sorted(
            n for n in filenames if any(r.matches(prefix + n, n, False) for r in rules)
        ):
            files.append(Path(dirpath, name))
    return files, dirs
