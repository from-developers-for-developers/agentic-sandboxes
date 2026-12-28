# SPDX-License-Identifier: GPL-3.0-or-later
"""The agent's own credential, kept on this machine and out of the sandbox.

The agent never holds its login: it gets a
placeholder, and agbox's proxy in the sandbox, running as a user of its own,
swaps the real token in on the way to the agent's API. The token is stored
here, in the macOS Keychain or, elsewhere, in a file only you can read under
~/.config/agbox; at each start agbox copies it to its state folder (outside
the project, also only yours), from where it is mounted into a folder only
root can enter in the sandbox, and removed again once no sandbox of the
folder runs.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .config import app_name, config_home
from .errors import AgboxError

# `security`'s exit status for an entry that is not there: the low byte of
# errSecItemNotFound (-25300). Any other failure says nothing about whether
# there is one.
NOT_FOUND = 44


def keychain_service() -> str:
    """The Keychain entries' service: agbox's own, or a second install's."""
    return app_name()


def _keychain() -> bool:
    return sys.platform == "darwin" and shutil.which("security") is not None


def _file(agent: str) -> Path:
    return config_home() / "credentials" / agent


def checked(token: str) -> str:
    """The token as stored: one line of printable text, no spaces."""
    token = token.strip()
    if not token:
        raise AgboxError("no token given")
    if any(c.isspace() or not c.isprintable() or not c.isascii() for c in token):
        raise AgboxError("a token is one line of letters, digits and signs")
    return token


def store(agent: str, token: str) -> None:
    token = checked(token)
    if _keychain():
        # -U: replace an earlier one. The token is an argument of `security`
        # for the moment it runs, visible to your own processes only.
        result = subprocess.run(
            [
                "security",
                "add-generic-password",
                "-U",
                "-s",
                keychain_service(),
                "-a",
                agent,
                "-w",
                token,
            ],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise AgboxError(
                f"could not store the token in the Keychain: {result.stderr.strip()}"
            )
        return
    write_private(_file(agent), token + "\n")


def _refused(action: str, agent: str, reason: str) -> AgboxError:
    return AgboxError(
        f"could not {action} the token `{agent}` (service `{keychain_service()}`) "
        f"in the macOS Keychain: {reason}. Unlock the Keychain or allow access "
        "when it asks, then try again"
    )


def _reason(result: subprocess.CompletedProcess[str]) -> str:
    """Why `security` failed; never its output, which may hold the token."""
    said = result.stderr.strip().rstrip(".")
    return said or f"`security` failed (exit status {result.returncode})"


def load(agent: str) -> str | None:
    """The stored token; None only when there is none. A Keychain that won't
    give it is an error: taken for "none", it would have callers fall back to
    something wider (1Password's app instead of a service account)."""
    if _keychain():
        result = subprocess.run(
            [
                "security",
                "find-generic-password",
                "-s",
                keychain_service(),
                "-a",
                agent,
                "-w",
            ],
            capture_output=True,
            text=True,
        )
        if result.returncode == NOT_FOUND:
            return None
        if result.returncode != 0:
            raise _refused("read", agent, _reason(result))
        token = result.stdout.strip()
        if not token:  # never stored so: `checked` refuses it
            raise _refused("read", agent, "it gave an empty one")
        return token
    path = _file(agent)
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8").strip() or None


def clear(agent: str) -> bool:
    """Remove the stored token; whether there was one. A Keychain that won't
    remove it is an error: the token is still there."""
    if _keychain():
        result = subprocess.run(
            [
                "security",
                "delete-generic-password",
                "-s",
                keychain_service(),
                "-a",
                agent,
            ],
            capture_output=True,
            text=True,
        )
        if result.returncode not in (0, NOT_FOUND):
            raise _refused("remove", agent, _reason(result))
        return result.returncode == 0
    path = _file(agent)
    existed = path.is_file()
    path.unlink(missing_ok=True)
    return existed


def write_private(path: Path, text: str) -> None:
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
