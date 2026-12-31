# SPDX-License-Identifier: GPL-3.0-or-later
"""Files only you can read, under ~/.config/agbox: where there is no
Keychain."""

from __future__ import annotations

from pathlib import Path

from .. import private
from ..config import config_home
from .base import Store


class PrivateFile(Store):
    name = "file"
    title = "private file"

    def available(self) -> bool:
        return True

    def read(self, key: str) -> str | None:
        path = _path(key)
        if not path.is_file():
            return None
        return path.read_text(encoding="utf-8").strip() or None

    def write(self, key: str, token: str) -> None:
        private.write(_path(key), token + "\n")

    def remove(self, key: str) -> bool:
        path = _path(key)
        existed = path.is_file()
        path.unlink(missing_ok=True)
        return existed


def _path(key: str) -> Path:
    return config_home() / "credentials" / key
