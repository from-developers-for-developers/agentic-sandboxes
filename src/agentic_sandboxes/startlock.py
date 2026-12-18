# SPDX-License-Identifier: GPL-3.0-or-later
"""Locks between agbox processes working on one folder's sandboxes: a
terminal session, SSH apps' connections, `agbox stop`, `agbox reset`.

- The start lock: one start, check or stop of the folder's sandbox for SSH
  apps, or a reset, at a time. Its file holds the holder's process number,
  shown to whoever waits.
- The token lock: a start holds it shared from writing the tokens it mounts
  (the agent's, the git hosts') until its container runs; removing those
  tokens takes it alone, and is skipped while a start holds it, so no start
  loses its tokens between writing and mounting them.

- The workspace lock: one helper run on an isolated workspace's clone at a
  time (a start's, `agbox sync`'s, a fetch's), since they share its transfer
  folder.

All live under agbox's cache, beside the folder's state rather than in it,
so `agbox reset` removing the state never removes a lock someone holds.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import IO

from .config import Config, cache_dir


def _file(config: Config, kind: str) -> Path:
    folder = cache_dir() / "locks"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    return folder / f"{config.folder_id}.{kind}"


@contextlib.contextmanager
def starting(config: Config) -> Iterator[None]:
    """The start lock, waited for (saying who holds it)."""
    path = _file(config, "start")
    with path.open("a+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock.seek(0)
            holder = lock.read().strip() or "another agbox"
            print(
                "agbox: waiting for the sandbox for SSH apps to start or stop "
                f"(process {holder}; it may be building the image)",
                file=sys.stderr,
            )
            fcntl.flock(lock, fcntl.LOCK_EX)
        lock.seek(0)
        lock.truncate()
        lock.write(f"{os.getpid()}\n")
        lock.flush()
        try:
            yield
        finally:
            lock.seek(0)
            lock.truncate()


class Tokens:
    """The token lock, held shared by one start; `release()` once its
    container runs (more than once is fine)."""

    def __init__(self, config: Config) -> None:
        self._lock: IO[str] | None = _file(config, "tokens").open("a")
        fcntl.flock(self._lock, fcntl.LOCK_SH)
        self._guard = threading.Lock()

    def release(self) -> None:
        with self._guard:
            if self._lock is not None:
                self._lock.close()  # closing it releases the lock
                self._lock = None

    def release_when(self, done: Callable[[], bool], every: float = 0.5) -> None:
        """Release once `done()` says so (the container runs), watching in
        the background."""

        def watch() -> None:
            stop = threading.Event()
            while self._lock is not None and not stop.wait(every):
                with contextlib.suppress(Exception):
                    if done():
                        break
            self.release()

        threading.Thread(target=watch, daemon=True).start()


@contextlib.contextmanager
def tokens_starting(config: Config) -> Iterator[Tokens]:
    tokens = Tokens(config)
    try:
        yield tokens
    finally:
        tokens.release()


@contextlib.contextmanager
def tokens_unused(config: Config) -> Iterator[bool]:
    """Whether no start is between writing its tokens and mounting them
    (True: they may be removed now, and none will start meanwhile)."""
    with _file(config, "tokens").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        yield True


@contextlib.contextmanager
def workspace(config: Config) -> Iterator[None]:
    """The workspace lock, waited for."""
    with _file(config, "workspace").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
