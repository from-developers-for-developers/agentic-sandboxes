# SPDX-License-Identifier: GPL-3.0-or-later
"""What agbox is doing, for `agbox --verbose` (or AGBOX_VERBOSE=1): each step
of a start with the time it took, and the docker commands it runs, on stderr.

Only docker's commands are shown: others agbox runs (the keychain's,
1Password's) can carry a secret in their arguments.
"""

from __future__ import annotations

import contextlib
import os
import shlex
import sys
import threading
import time
from collections.abc import Iterator

VARIABLE = "AGBOX_VERBOSE"
# A command longer than this is cut: the agent's first message can be pages.
COMMAND_SHOWN = 240

_started = time.monotonic()
# Work done while the agent's session holds the terminal says nothing there.
_local = threading.local()


def enabled() -> bool:
    if getattr(_local, "silent", False):
        return False
    return os.environ.get(VARIABLE, "") not in ("", "0")


@contextlib.contextmanager
def silenced() -> Iterator[None]:
    """Nothing from this thread while it runs (agbox-fetch's fetches)."""
    before = getattr(_local, "silent", False)
    _local.silent = True
    try:
        yield
    finally:
        _local.silent = before


def note(text: str) -> None:
    """One line, stamped with the seconds since agbox started."""
    if enabled():
        elapsed = time.monotonic() - _started
        print(f"agbox: [{elapsed:6.1f}s] {text}", file=sys.stderr, flush=True)


@contextlib.contextmanager
def step(text: str) -> Iterator[None]:
    """A step: said as it begins, and how long it took once it ends."""
    if not enabled():
        yield
        return
    note(f"{text}...")
    began = time.monotonic()
    try:
        yield
    finally:
        note(f"{text}: {time.monotonic() - began:.1f}s")


def command(args: list[str]) -> None:
    """A docker command agbox is about to run."""
    if enabled():
        text = shlex.join(args)
        if len(text) > COMMAND_SHOWN:
            text = text[:COMMAND_SHOWN] + " [...]"
        note(f"$ {text}")
