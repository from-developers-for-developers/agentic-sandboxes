# SPDX-License-Identifier: GPL-3.0-or-later
"""`sandbox.shared: live`: while a session runs, the files of the shared
folder cross by themselves, both ways (shared.py).

The agbox that waits for the session looks every few seconds whether either
side changed, and exchanges once nothing has moved between two looks, so a
file still being written isn't sent half done. Your side is looked at here;
the sandbox's with one command in its container, run as the agent's user,
whose answer is only compared with the one before: the worst the agent can
make of it is an exchange too many, or none. What crosses, and how, is
decided by the exchange, from the files themselves.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from . import docker, progress, shared
from .hostwatch import Looper
from .workspace import Clone

POLL = 2.0  # seconds from one look to the next
MAX_NOTES = 20


class Exchanger(Looper):
    """Calls `exchange` when either side changed and is at rest."""

    def __init__(
        self,
        clones: Sequence[Clone],
        container: Callable[[], str | None],
        exchange: Callable[[], list[str]],
        poll: float = POLL,
    ) -> None:
        super().__init__(poll)
        self._clones = clones
        self._container = container
        self._exchange = exchange
        self._id: str | None = None
        self._last: object = None  # both sides at the last look
        self._done: object = None  # both sides at the last exchange
        self.notes: list[str] = []  # for you, once the session is over

    def look(self) -> None:
        with progress.silenced():
            theirs = self._theirs()
            if theirs is None:
                return
            state = (shared.signature(self._clones), theirs)
            still, self._last = state == self._last, state
            if not still or state == self._done:
                return
            told = self._exchange()
            self.notes += [n for n in told if n not in self.notes]
            del self.notes[MAX_NOTES:]
            self._done = state

    def _theirs(self) -> str | None:
        """What the sandbox's files look like; None: it doesn't run."""
        self._id = self._id or self._container()
        if self._id is None:
            return None
        folders = [str(c.root / c.folder.shared) for c in self._clones]
        found = docker.look_in(self._id, folders)
        if found is None:
            self._id = None
        return found
