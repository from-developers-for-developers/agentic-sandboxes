# SPDX-License-Identifier: GPL-3.0-or-later
"""`sandbox.folders`: folders the sandbox has beside its clone.

Without `from`, the sandbox's own: agbox makes it in its data folder on this
machine and mounts it, writable, at `at` in the clone. What a tool keeps
there outlives the clone, and Docker. With `from`, a folder of the project on
this machine, read-only, at `/mnt/NAME`.

This module reads the setting and checks what the settings alone can tell;
`workspace.py` checks the folders themselves, at every start. agbox never
reads, runs or makes sense of what is in them.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .errors import ConfigError
from .hidden import SKIP_DIRS

KEYS = ("at", "from")
# Where a project folder is shown: outside the clone and all the sandbox uses.
SHOWN_AT = re.compile(r"/mnt/[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
# agbox's own in a project, at its top: settings, rules, the shared folder.
OWN_NAMES = re.compile(r"\.agbox|agbox.*\.ya?ml|agbox-rules\.md")


@dataclass(frozen=True)
class SandboxFolder:
    at: str  # relative to the project; with `source`, /mnt/NAME
    source: str | None = None  # `from`: relative to the project, read-only

    @property
    def written(self) -> dict[str, str]:
        """As agbox.yaml has it."""
        return {"at": self.at, **({"from": self.source} if self.source else {})}

    @property
    def store_name(self) -> str:
        """Its folder's name in agbox's data: readable, and no other's."""
        slug = re.sub(r"[^a-z0-9]+", "-", self.at.lower()).strip("-")[:40]
        digest = hashlib.sha256(self.at.encode()).hexdigest()[:8]
        return f"{slug}-{digest}" if slug else digest


def parse(value: Any, where: str) -> list[SandboxFolder]:
    """The setting as written (None: not set); `where` names it in errors."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{where} must be a list of folders (`- at: .cache`)")
    found: list[SandboxFolder] = []
    for number, item in enumerate(value, 1):
        here = f"{where}[{number}]"
        if not isinstance(item, dict) or not all(
            isinstance(v, str) for v in item.values()
        ):
            raise ConfigError(f"{here}: a mapping with `at:` and maybe `from:`, texts")
        unknown = sorted(str(k) for k in set(item) - set(KEYS))
        if unknown or "at" not in item:
            raise ConfigError(
                f"{here}: "
                + (f"unknown {', '.join(unknown)}; " if unknown else "no `at`; ")
                + f"it holds {', '.join(KEYS)}"
            )
        found.append(_folder(item, here))
    for number, folder in enumerate(found):
        for other in found[:number]:
            if overlap(folder.at, other.at):
                raise ConfigError(
                    f"{where}: {other.at} and {folder.at} are, or hold, one another"
                )
    return found


def _folder(item: dict[str, str], here: str) -> SandboxFolder:
    if "from" not in item:
        at = _relative(item["at"], f"{here}: at")
        if OWN_NAMES.fullmatch(PurePosixPath(at).parts[0].casefold()):
            raise ConfigError(f"{here}: at: {at} is agbox's own")
        return SandboxFolder(at)
    source = _relative(item["from"], f"{here}: from")
    if any(part in SKIP_DIRS for part in PurePosixPath(source).parts):
        raise ConfigError(
            f"{here}: from: {source} is in a folder of third-party code, which "
            "`security.hidden` isn't looked for in"
        )
    if not SHOWN_AT.fullmatch(item["at"]):
        raise ConfigError(
            f"{here}: at: {item['at']!r}: a folder with `from` goes to /mnt/NAME"
        )
    return SandboxFolder(item["at"], source)


def _relative(text: str, where: str) -> str:
    """A path inside the project, plainly written."""
    parts = PurePosixPath(text).parts
    if (
        not parts
        or text != text.strip()
        or text.startswith(("/", "~"))
        or ".." in parts
        or any(c in "\\*?[]" or unicodedata.category(c)[0] == "C" for c in text)
    ):
        raise ConfigError(
            f"{where}: {text!r} must be a folder inside the project, relative to "
            "it (no leading / or ~, no .., no wildcard)"
        )
    if any(part.casefold() == ".git" for part in parts):
        raise ConfigError(f"{where}: {text!r} is, or is in, a git directory")
    return str(PurePosixPath(*parts))


def overlap(one: str, other: str) -> bool:
    """Whether the paths are the same or one holds the other; letter case
    ignored, as some disks do."""
    first = PurePosixPath(one.casefold())
    second = PurePosixPath(other.casefold())
    return first == second or first in second.parents or second in first.parents


def check(
    folders: Iterable[SandboxFolder],
    where: str,
    taken: Iterable[tuple[str, str]],
    mounted: Iterable[Path],
) -> None:
    """Refuse a folder over something else the sandbox has. taken: (path in
    the project, whose); mounted: the absolute paths of the clones and of
    sandbox.mounts."""
    taken, mounted = list(taken), list(mounted)
    for folder in folders:
        if folder.source is None:
            for path, whose in taken:
                if overlap(folder.at, path):
                    raise ConfigError(
                        f"{where}: {folder.at} is, holds or is inside {path} "
                        f"({whose}); only one of them can be there"
                    )
            continue
        for mount in mounted:
            if overlap(folder.at, str(mount)):
                raise ConfigError(
                    f"{where}: {folder.at} is, holds or is inside {mount}, which "
                    "the sandbox has there already; give it another name"
                )
