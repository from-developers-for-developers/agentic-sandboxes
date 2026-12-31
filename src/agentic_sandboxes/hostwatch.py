# SPDX-License-Identifier: GPL-3.0-or-later
"""While a session runs, your new commits go into the sandbox by themselves.

The agbox that waits for the session looks every few seconds whether a branch
or tag of your repositories moved, and then sends them in as `agbox push` does,
without other files: they are at host/<branch> in the clone, and what the
agent has checked out stays as it is. It looks at your repositories alone, so
nothing in the sandbox can ask for it. Nothing is shown in your terminal,
which the agent's session holds.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence

from . import workspace
from .errors import AgboxError
from .workspace import Clone

POLL = 5.0  # seconds from one look to the next
MAX_WAIT = 300.0  # the longest wait after sends that failed

Refs = list[tuple[str, str]]


class Looper:
    """Calls `look` every few seconds, in a thread of its own."""

    def __init__(self, poll: float) -> None:
        self._poll = poll
        self._stopping = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True)
        self.problem = ""  # why the last look failed; "" once one worked

    def look(self) -> None:
        raise NotImplementedError

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        """No more; waits for a send that runs to end."""
        self._stopping.set()
        self._thread.join()

    def _watch(self) -> None:
        wait = self._poll
        while not self._stopping.wait(wait):
            try:
                self.look()
                self.problem = ""
                wait = self._poll
            except (AgboxError, OSError) as error:
                self.problem = str(error)
                wait = min(wait * 2, MAX_WAIT)
            except Exception as error:  # noqa: BLE001 - tried again, told later
                self.problem = type(error).__name__
                wait = min(wait * 2, MAX_WAIT)


class Watcher(Looper):
    """Calls `send` with the clones whose repository has something new."""

    def __init__(
        self,
        clones: Sequence[Clone],
        send: Callable[[list[Clone]], None],
        poll: float = POLL,
    ) -> None:
        super().__init__(poll)
        self._clones = clones
        self._send = send
        # Each clone's branches and tags as last sent, by its volume.
        self._seen: dict[str, Refs] = {}

    def look(self) -> None:
        """Send what is new since the last look, if anything is."""
        moved: dict[str, Refs] = {}
        clones = []
        for clone in self._clones:
            refs = workspace.refs(clone.root)
            if clone.volume in self._seen:
                new = self._seen[clone.volume] != refs
            else:  # the first look: against what the start sent
                new = not workspace.has_sent(clone, refs)
            if new:
                clones.append(clone)
                moved[clone.volume] = refs
            else:
                self._seen[clone.volume] = refs
        if clones:
            self._send(clones)
            self._seen.update(moved)
