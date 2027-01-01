# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox folders`: where the folders of sandbox.folders are on this machine."""

from __future__ import annotations

from pathlib import Path

from .. import config as cfg
from .. import workspace
from ..approval import shown
from ..errors import AgboxError
from ..sandboxfolders import SandboxFolder


def show(config: cfg.Config, at: str | None) -> int:
    """Each folder, or with `at` the path of that one alone, for a script."""
    entries = config.extra_folders
    if at is not None:
        wanted = at.rstrip("/").removeprefix("./")
        for entry in entries:
            if entry.at == wanted:
                print(_here(config, entry))
                return 0
        raise AgboxError(f"sandbox.folders has no folder at {at}")
    if not entries:
        print("agbox: no sandbox.folders in this folder's settings")
    for entry in entries:
        kind = "read-only" if entry.source else "the sandbox's own"
        path = _here(config, entry)
        missing = "" if path.is_dir() else ", not there yet"
        print(f"{shown(entry.at)}  {shown(str(path))}  ({kind}{missing})")
    return 0


def _here(config: cfg.Config, entry: SandboxFolder) -> Path:
    if entry.source is not None:
        return config.root / entry.source
    return workspace.kept_folder(config, entry)
