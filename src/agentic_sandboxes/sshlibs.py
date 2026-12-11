# SPDX-License-Identifier: GPL-3.0-or-later
"""The libraries `agbox enable ssh --gateway` needs (paramiko, cryptography
and theirs), fetched only for it, only after you agree.

They go into a folder of their own under your data folder, not into agbox's
environment, so a plain agbox (terminal, or `--app-login`) never has them, and
only the gateway loads them. pip installs exactly the versions and files
assets/ssh-requirements.txt lists, by checksum, and wheels only, so nothing
runs while installing. `agbox disable ssh` leaves them; delete the folder to
remove them.
"""

from __future__ import annotations

import hashlib
import importlib.util
import shutil
import subprocess
import sys
import tempfile
from importlib.resources import as_file, files
from pathlib import Path

from .config import data_dir
from .errors import AgboxError

REQUIREMENTS = files("agentic_sandboxes") / "assets" / "ssh-requirements.txt"


def folder() -> Path:
    version = f"py{sys.version_info.major}{sys.version_info.minor}"
    return data_dir() / "ssh-libs" / version


def _pinned() -> str:
    return REQUIREMENTS.read_text(encoding="utf-8")


def load() -> None:
    """Make the fetched libraries importable; refuse when they are missing."""
    if not _usable():
        raise AgboxError(
            "the SSH gateway's libraries are not installed: run "
            "`agbox enable ssh --gateway` in a terminal"
        )


def _fingerprint() -> str:
    """What `.complete` holds: the pinned list it was fetched by, so a new
    agbox release with other pins fetches again."""
    return hashlib.sha256(_pinned().encode()).hexdigest()


def _usable() -> bool:
    where = folder()
    try:
        done = (where / ".complete").read_text(encoding="utf-8").strip()
    except OSError:
        return False
    if done != _fingerprint():
        return False
    if str(where) not in sys.path:
        sys.path.insert(0, str(where))
    # Found, not imported: only the gateway runs them.
    return importlib.util.find_spec("paramiko") is not None


def ensure(interactive: bool) -> None:
    """Fetch the libraries unless they are there; asks first."""
    if _usable():
        return
    names = ", ".join(
        line.split("==")[0] for line in _pinned().splitlines() if "==" in line
    )
    where = folder()
    print(
        "agbox: --gateway runs an SSH server inside agbox, which needs these "
        f"libraries from PyPI: {names}.\n"
        f"agbox: they go into {where}, pinned by checksum, and only the gateway "
        "loads them."
    )
    if not interactive:
        raise AgboxError("run `agbox enable ssh --gateway` in a terminal to fetch them")
    try:
        answer = input("Fetch them now? [y/N] ")
    except EOFError:
        answer = ""
    if answer.strip().lower() not in ("y", "yes"):
        raise AgboxError("nothing changed")
    install(where)


def _pip(*args: str) -> list[str]:
    # Isolated (`-I`): a `pip` package in the folder agbox runs from, or a
    # PYTHON* variable, is never what runs.
    return [sys.executable, "-I", "-m", "pip", *args]


def install(where: Path) -> None:
    neutral = tempfile.gettempdir()
    if subprocess.run(_pip("--version"), capture_output=True, cwd=neutral).returncode:
        raise AgboxError(
            f"pip is not available to {sys.executable}; install pip for it, "
            "or use `agbox enable ssh --app-login`"
        )
    where.parent.mkdir(parents=True, exist_ok=True)
    # Into a new folder first: a cut-short install never counts as one.
    staging = Path(tempfile.mkdtemp(dir=where.parent, prefix=".fetching-"))
    try:
        with as_file(REQUIREMENTS) as requirements:
            code = subprocess.call(
                _pip(
                    "--isolated",  # no pip.conf or PIP_* of yours
                    "install",
                    "--disable-pip-version-check",
                    "--no-input",
                    "--require-hashes",
                    "--only-binary",
                    ":all:",
                    "--no-deps",
                    "--target",
                    str(staging),
                    "-r",
                    str(requirements),
                ),
                cwd=neutral,
            )
        if code != 0:
            raise AgboxError("fetching the libraries failed; see pip's output above")
        (staging / ".complete").write_text(_fingerprint() + "\n")
        shutil.rmtree(where, ignore_errors=True)
        try:
            staging.replace(where)
        except OSError as error:
            raise AgboxError(f"{where} can't be replaced ({error.strerror})") from None
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    if not _usable():
        raise AgboxError(f"the libraries in {where} could not be loaded")
