# SPDX-License-Identifier: GPL-3.0-or-later
"""What a running isolated sandbox may ask the agbox that waits for it on
this machine: to fetch its branches now (agbox-fetch, sandbox_fetch.py),
rather than when the session ends.

The session's agbox listens on a Unix socket of its own, in the folder's
state, mounted into that session's container alone: no network, no port, and
a request can only be about the sandbox it comes from. The one request is
`fetch`, with no arguments; the fetch it runs is `agbox fetch`'s, with its
limits (only refs/remotes/agbox/*, every object checked, no checkout).
Requests while a fetch runs make one more after it, and a fetch starts at
least MIN_INTERVAL after the last one ended, so a commit loop can't keep this
machine busy.
Nothing is shown in your terminal, which the agent's session holds: the
answer goes to whoever asked.
"""

from __future__ import annotations

import contextlib
import os
import socket
import threading
import time
from collections.abc import Callable
from pathlib import Path

from .errors import AgboxError
from .sandbox_fetch import REQUEST

# Where the container sees the socket: sandbox_fetch.SOCKET.
# Where the sandbox mounts the socket: a folder only root enters; the
# entrypoint relays it to the agent (sandbox_fetch.RELAY_UPSTREAM).
TARGET = "/run/agbox-requests/upstream.sock"
MIN_INTERVAL = 15.0  # seconds from one fetch's end to the next one's start
MAX_CLIENTS = 8  # connections waiting at once; more are refused
READ_TIMEOUT = 5.0  # for the request line
MAX_REQUEST = 64  # bytes of a request line
ACCEPT_POLL = 0.5  # how soon a stopped server's listener notices
ANSWER_TIMEOUT = 900.0  # waiting for the fetch that covers a request
# sun_path: 104 bytes on macOS, 108 on Linux, with the closing NUL.
MAX_PATH = 103

Action = Callable[[], list[str]]


def socket_path(state_dir: Path) -> Path:
    """This session's socket: one per agbox process."""
    return state_dir / "requests" / f"{os.getpid()}.sock"


class Server:
    """Answers `fetch` requests on `path` by running `action`, which returns
    the lines to tell the sandbox, or raises with why it failed."""

    def __init__(
        self, path: Path, action: Action, min_interval: float = MIN_INTERVAL
    ) -> None:
        self.path = path
        self._action = action
        self._min_interval = min_interval
        self._changed = threading.Condition()
        self._asked = 0  # requests counted; each fetch covers those before it
        self._done = 0  # the last request a finished fetch covered
        # (last request covered, answer) of the fetches a request still
        # waiting needs, oldest first; and those requests.
        self._answers: list[tuple[int, str]] = []
        self._waiting: set[int] = set()
        self._stopping = False
        self._clients = threading.BoundedSemaphore(MAX_CLIENTS)
        self._listener: socket.socket | None = None
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        if len(str(self.path).encode()) > MAX_PATH or ":" in str(self.path):
            raise OSError(f"{self.path}: no path for a socket (too long, or a `:`)")
        folder = self.path.parent
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        if folder.is_symlink():
            raise OSError(f"{folder} is a symbolic link")
        folder.chmod(0o700)
        with contextlib.suppress(FileNotFoundError):
            self.path.unlink()  # this process number's, from an agbox long gone
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(str(self.path))
            # Its folder (0700) keeps it from other users here; in the
            # container the agent's user may not show as yours (rootless
            # Docker, a VM's file sharing).
            self.path.chmod(0o666)
            listener.listen(MAX_CLIENTS)
        except OSError:
            listener.close()
            raise
        self._listener = listener
        for target in (self._accept, self._work):
            thread = threading.Thread(target=target, daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        """No more requests; waits for a fetch that runs to end."""
        with self._changed:
            self._stopping = True
            self._changed.notify_all()
        for thread in self._threads:
            thread.join(timeout=ANSWER_TIMEOUT)
        if self._listener is not None:
            self._listener.close()
        with contextlib.suppress(FileNotFoundError):
            self.path.unlink()

    def _accept(self) -> None:
        assert self._listener is not None
        # Not woken by close() everywhere: it looks up now and then.
        self._listener.settimeout(ACCEPT_POLL)
        while not self._stopping:
            try:
                connection, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return  # stopped
            connection.setblocking(True)
            if not self._clients.acquire(blocking=False):
                # What it sent already, without waiting: unread, the closing
                # would reset the connection, and the answer be lost.
                connection.setblocking(False)
                with contextlib.suppress(OSError):
                    connection.recv(MAX_REQUEST)
                _reply(connection, "failed: too many requests at once")
                continue
            threading.Thread(
                target=self._serve, args=(connection,), daemon=True
            ).start()

    def _serve(self, connection: socket.socket) -> None:
        try:
            connection.settimeout(READ_TIMEOUT)
            request = _read_line(connection)
            if request != REQUEST:
                _reply(connection, "failed: agbox takes only `fetch`")
                return
            _reply(connection, self._wait_for_fetch())
        finally:
            self._clients.release()

    def _wait_for_fetch(self) -> str:
        """Ask for a fetch, and the answer of the first one to start after."""
        deadline = time.monotonic() + ANSWER_TIMEOUT
        with self._changed:
            if self._stopping:
                return "failed: the session is ending; agbox fetches then"
            self._asked += 1
            mine = self._asked
            self._waiting.add(mine)
            self._changed.notify_all()
            try:
                while self._done < mine and not self._stopping:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        return "failed: no answer in time"
                    self._changed.wait(left)
                for covered, answer in self._answers:
                    if covered >= mine:
                        return answer
                return "failed: the session is ending; agbox fetches then"
            finally:
                self._waiting.discard(mine)

    def _work(self) -> None:
        last = -self._min_interval
        while True:
            with self._changed:
                while self._asked == self._done and not self._stopping:
                    self._changed.wait()
                if self._stopping:
                    return
            # Wait out the interval; requests meanwhile join this fetch.
            pause = last + self._min_interval - time.monotonic()
            if pause > 0:
                with self._changed:
                    self._changed.wait_for(lambda: self._stopping, timeout=pause)
                    if self._stopping:
                        return
            with self._changed:
                covered = self._asked
            try:
                lines = self._action()
                answer = "\n".join(["ok", *lines])
            except AgboxError as error:
                answer = f"failed: {error}"
            except Exception:  # noqa: BLE001 - nothing of this machine's told
                answer = (
                    "failed: the fetch failed; `agbox fetch` on your machine says why"
                )
            last = time.monotonic()  # the interval is from a fetch's end
            with self._changed:
                self._done = covered
                oldest = min(self._waiting, default=covered)
                self._answers = [
                    (last, told)
                    for last, told in [*self._answers, (covered, answer)]
                    if last >= oldest
                ]
                self._changed.notify_all()


def _read_line(connection: socket.socket) -> bytes:
    """Up to MAX_REQUEST bytes, to the first line break or the end; what
    comes after is read and dropped, so the answer still reaches the caller."""
    data = b""
    try:
        while b"\n" not in data and len(data) <= MAX_REQUEST:
            chunk = connection.recv(MAX_REQUEST)
            if not chunk:
                break
            data += chunk
    except OSError:
        return b""
    line, newline, _ = data.partition(b"\n")
    return line + newline if len(line) <= MAX_REQUEST else b""


def _reply(connection: socket.socket, text: str) -> None:
    with contextlib.suppress(OSError):
        connection.settimeout(READ_TIMEOUT)
        connection.sendall(text.encode("utf-8", "replace") + b"\n")
    connection.close()
