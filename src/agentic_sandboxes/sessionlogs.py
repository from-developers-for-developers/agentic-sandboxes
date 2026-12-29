# SPDX-License-Identifier: GPL-3.0-or-later
"""The logs the sandbox's proxy keeps on this machine (mcplog.py, egress.py):
a folder per project, with a file per start.

The entrypoint makes each file as root in a folder only root may enter in the
sandbox, and the proxy appends to it (sandbox_mcplog.LogFile). The folder is
beside agbox's state for the project, not in it: `agbox reset` leaves the
logs, `agbox reset --all` removes them.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .config import ConfigError

# How long a session's log is kept, and how much one folder's logs may take:
# a start removes the oldest past either.
KEPT_DAYS = 30
KEPT_BYTES = 256 * 1024 * 1024


def prepare(path: Path, days: int = KEPT_DAYS, size: int = KEPT_BYTES) -> None:
    """The logs' folder, made before Docker would, without what is too old or
    too much."""
    if path.is_symlink():
        raise ConfigError(f"{path} is a symbolic link; remove it and start again")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)
    kept = 0
    oldest = time.time() - days * 24 * 3600
    for file in reversed(files(path)):
        info = file.stat()
        kept += info.st_size
        if info.st_mtime < oldest or kept > size:
            file.unlink(missing_ok=True)


def files(path: Path) -> list[Path]:
    """Every session's log, the oldest first (they are named by their start)."""
    if path.is_symlink() or not path.is_dir():
        return []
    return sorted(f for f in path.iterdir() if f.is_file() and not f.is_symlink())


def entries(file: Path) -> Iterator[dict[str, Any]]:
    """One session's entries; a line cut short is passed over."""
    descriptor = os.open(file, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, encoding="utf-8", errors="replace") as lines:
        for line in lines:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict):
                yield entry


def clear(path: Path) -> int:
    """Remove the logs; how many there were. A running session's goes too:
    what it logs from then on is lost."""
    found = files(path)
    for file in found:
        file.unlink(missing_ok=True)
    return len(found)
