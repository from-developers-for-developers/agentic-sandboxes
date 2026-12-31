# SPDX-License-Identifier: GPL-3.0-or-later
"""The macOS Keychain, through its `security` command."""

from __future__ import annotations

import shutil
import subprocess
import sys

from ..config import app_name
from ..errors import AgboxError
from .base import Store

# `security`'s exit status for an entry that is not there: the low byte of
# errSecItemNotFound (-25300). Any other failure says nothing about whether
# there is one.
NOT_FOUND = 44


def service() -> str:
    """The entries' service: agbox's own, or a second install's."""
    return app_name()


class Keychain(Store):
    name = "keychain"
    title = "macOS Keychain"

    def available(self) -> bool:
        return sys.platform == "darwin" and shutil.which("security") is not None

    def read(self, key: str) -> str | None:
        """A Keychain that won't give the token is an error: taken for "none",
        it would have callers fall back to something wider (1Password's app
        instead of a service account)."""
        result = _security("find-generic-password", key, "-w")
        if result.returncode == NOT_FOUND:
            return None
        if result.returncode != 0:
            raise _refused("read", key, _reason(result))
        token = result.stdout.strip()
        if not token:  # never stored so: `credentials.checked` refuses it
            raise _refused("read", key, "it gave an empty one")
        return token

    def write(self, key: str, token: str) -> None:
        # -U: replace an earlier one. The token is an argument of `security`
        # for the moment it runs, visible to your own processes only.
        result = _security("add-generic-password", key, "-U", "-w", token)
        if result.returncode != 0:
            raise AgboxError(
                f"could not store the token in the Keychain: {result.stderr.strip()}"
            )

    def remove(self, key: str) -> bool:
        """A Keychain that won't remove it is an error: the token is still
        there."""
        result = _security("delete-generic-password", key)
        if result.returncode not in (0, NOT_FOUND):
            raise _refused("remove", key, _reason(result))
        return result.returncode == 0


def _security(
    command: str, key: str, *options: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["security", command, "-s", service(), "-a", key, *options],
        capture_output=True,
        text=True,
    )


def _refused(action: str, key: str, reason: str) -> AgboxError:
    return AgboxError(
        f"could not {action} the token `{key}` (service `{service()}`) "
        f"in the macOS Keychain: {reason}. Unlock the Keychain or allow access "
        "when it asks, then try again"
    )


def _reason(result: subprocess.CompletedProcess[str]) -> str:
    """Why `security` failed; never its output, which may hold the token."""
    said = result.stderr.strip().rstrip(".")
    return said or f"`security` failed (exit status {result.returncode})"
