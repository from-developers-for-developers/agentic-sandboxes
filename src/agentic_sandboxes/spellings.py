# SPDX-License-Identifier: GPL-3.0-or-later
"""Every spelling of a file name that a case-insensitive folder treats as the
same file.

On a case-insensitive filesystem (macOS by default, shared into Docker
Desktop's VM), `.ENV` opens `.env`. Linux keeps a separate directory entry per
spelling of a file, and a bind mount covers only the entry it was made on: the
empty file mounted over `.env` leaves `.ENV` showing the real one. So a file
agbox covers is covered under every spelling: the ASCII case of each letter
and the Unicode characters that fold to the same letter (`ſ` for s, the
Kelvin sign for k). A folder has a single entry whatever its spelling, so only
the last part of a path needs this.

The number of spellings doubles with each letter, so a long name is refused
rather than half covered: an uncovered spelling is as good as no cover.
"""

from __future__ import annotations

import functools
import itertools
import math
import os
from collections.abc import Iterator
from pathlib import Path

from .errors import ConfigError

# Enough for any name of up to 10 characters with a dot (auth.json,
# master.key, .env.local), each mount costing a little at every start.
MAX_PER_FILE = 2048
MAX_TOTAL = 8192
_SURROGATES = range(0xD800, 0xE000)


class TooManySpellingsError(ConfigError):
    """`path` can't be covered: its own spellings are too many, or
    (`in_all`) those of every file together are."""

    def __init__(self, message: str, path: Path, in_all: bool) -> None:
        super().__init__(message)
        self.path = path
        self.in_all = in_all


@functools.cache
def _groups() -> dict[str, tuple[str, ...]]:
    """Characters by their case fold, for every fold shared by more than one
    character of the Basic Multilingual Plane. Folds to more than one
    character (ß -> ss) are left out: they change the name's length."""
    groups: dict[str, set[str]] = {}
    for code in range(0x10000):
        if code in _SURROGATES:
            continue
        char = chr(code)
        folded = char.casefold()
        if len(folded) == 1:
            groups.setdefault(folded, set()).add(char)
    return {k: tuple(sorted(v)) for k, v in groups.items() if len(v) > 1}


def equivalents(char: str) -> tuple[str, ...]:
    """`char` and every character a case-insensitive folder takes for it."""
    return _groups().get(char.casefold(), (char,))


def count(name: str) -> int:
    return math.prod(len(equivalents(char)) for char in name)


def spellings(name: str) -> list[str]:
    """Every spelling of `name`, itself included, sorted."""
    return sorted(_all(name))


def _all(name: str) -> Iterator[str]:
    return ("".join(p) for p in itertools.product(*map(equivalents, name)))


def case_insensitive(path: Path) -> bool:
    """Whether the filesystem holding `path` ignores case: the nearest part of
    the path with a letter in it is looked up under its other case. When the
    lookup fails for another reason than a missing name, agbox cannot tell,
    and refuses to start (fail closed): assuming either answer could leave a
    spelling uncovered or make Docker create empty files in the folder."""
    for part in (path, *path.parents):
        swapped = part.name.swapcase()
        if swapped != part.name:
            try:
                return part.samefile(part.with_name(swapped))
            except (FileNotFoundError, NotADirectoryError):
                return False
            except OSError as error:
                raise ConfigError(
                    f"not started: agbox cannot tell whether the disk holding "
                    f"{path} ignores case: looking up {part} under another "
                    f"spelling failed ({error})"
                ) from error
    return False


def cover(paths: list[Path], root: Path | None = None) -> dict[Path, list[Path]]:
    """For each existing file in `paths` on a case-insensitive filesystem,
    every other spelling of it, sorted; refuses names with too many."""
    result: dict[Path, list[Path]] = {}
    total = 0
    for path in paths:
        if count(path.name) == 1 or path.is_dir() or not path.exists():
            continue  # a missing file: another spelling would create one
        if not case_insensitive(path):
            continue
        number = count(path.name)
        if number > MAX_PER_FILE:
            raise TooManySpellingsError(_too_many(path, root, number), path, False)
        total += number
        if total > MAX_TOTAL:
            raise TooManySpellingsError(_too_many(path, root, None), path, True)
        result[path] = [
            path.with_name(other)
            for other in spellings(path.name)
            if other != path.name
        ]
    return result


def _too_many(path: Path, root: Path | None, number: int | None) -> str:
    """Why `path` can't be hidden, and what to hide instead. `number`: its
    own spellings; None when the total ran over."""
    from .hidden import folder_pattern  # hidden imports this module

    shown = os.path.relpath(path, root) if root else str(path)
    if number is not None:
        why = (
            f"each of its {number} spellings ({path.name.upper()}, "
            f"{path.name.capitalize()}, …) would need hiding, more than the "
            f"{MAX_PER_FILE} agbox allows for one file"
        )
    else:
        why = (
            "every spelling of every hidden file needs hiding, and with this "
            f"one they are more than the {MAX_TOTAL} agbox allows in all"
        )
    message = (
        f"not started: {shown} can't be hidden: this disk ignores case, so {why}. "
    )
    installed = _installed_folder(path, root)
    if installed is not None:
        hint = (
            f"It is in installed code: add `{installed.name}/` to `security.hidden` to "
            "hide that whole folder, which works for any name inside"
        )
    elif root is not None and root in path.parent.parents:
        folder = folder_pattern(path.parent, root)
        hint = (
            f"Hide its folder instead, which works for any name inside: add "
            f"`{folder}` to `security.hidden`, or move the file into a folder of its "
            "own and hide that"
        )
    else:
        hint = (
            "Move it into a folder of its own, e.g. `secrets/`, and hide that: "
            "a hidden folder works for any name inside"
        )
    return (
        message
        + hint
        + (
            ". Or keep the project on a case-sensitive APFS volume (Disk Utility), "
            "where one mount covers a file"
        )
    )


def _installed_folder(path: Path, root: Path | None) -> Path | None:
    """The outermost folder of installed code (a Python environment,
    node_modules, …) that holds path, if any; only below `root`, since
    `hidden` reaches no folder above it."""
    from .hidden import third_party  # hidden imports this module

    found = None
    for folder in path.parents:
        if folder == root:
            break
        if third_party(folder):
            found = folder
    return found
