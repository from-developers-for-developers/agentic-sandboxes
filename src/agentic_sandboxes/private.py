# SPDX-License-Identifier: GPL-3.0-or-later
"""Files that are yours alone."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from .errors import AgboxError


def write(path: Path, text: str) -> None:
    """Replace `path` with `text`, readable by you alone, in a folder that
    is yours alone, never through a link."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    if path.is_symlink():
        raise AgboxError(f"{path} is a symbolic link; remove it and try again")
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        Path(temporary).replace(path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
