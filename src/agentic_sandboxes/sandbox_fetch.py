#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""agbox-fetch, installed in the sandbox image as /usr/local/bin/agbox-fetch.

In an isolated workspace, asks agbox on your machine to fetch the sandbox's
branches now, as `agbox fetch` there would (agbox/<branch>, every clone's),
rather than when the session ends. It can ask for that and nothing else:
the request has no arguments, and agbox decides what a fetch does. The
clone's post-commit hook runs it after each commit, in the background.

  agbox-fetch                 fetch now; says what came out
  agbox-fetch --background    ask, and return at once (the hook's way)

The session's socket from your machine is mounted where only root may go
(RELAY_UPSTREAM): Docker Desktop hands it over as root's, which the agent's
user can't connect to. The entrypoint runs `--relay` as root with no
capability but reading it, and offers the agent's user SOCKET instead. The
relay reads nothing from whoever connects: each connection is one request,
the same fixed one.

Runs on the image's own python3: standard library only, Python 3.7 syntax.
"""

from __future__ import annotations

import os
import socket
import sys
import threading
from pathlib import Path

SOCKET = "/run/agbox/requests.sock"
RELAY_UPSTREAM = "/run/agbox-requests/upstream.sock"
RELAY_CLIENTS = 8  # connections relayed at once; more are closed at once
RELAY_READ_TIMEOUT = 5  # for whatever a client sends, which is dropped
RELAY_MAX_READ = 4096
REQUEST = b"fetch\n"
# A fetch waits for the one before it and its bundle; far above either.
TIMEOUT = 600
MAX_ANSWER = 64 * 1024
UNAVAILABLE = (
    "agbox-fetch: no agbox on your machine takes requests for this session "
    "(only an isolated workspace's session in a terminal does); its branches "
    "are fetched when the session ends, or with `agbox fetch` there"
)


def ask(path: str | None = None) -> tuple[int, str]:
    """(exit code, agbox's answer): 0 when the fetch ran."""
    path = path or SOCKET
    if not Path(path).exists():
        return 1, UNAVAILABLE
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(TIMEOUT)
    try:
        connection.connect(path)
        connection.sendall(REQUEST)
        connection.shutdown(socket.SHUT_WR)
        answer = b""
        while len(answer) <= MAX_ANSWER:
            chunk = connection.recv(4096)
            if not chunk:
                break
            answer += chunk
    except OSError as error:
        return 1, f"{UNAVAILABLE}: {error}"
    finally:
        connection.close()
    text = answer[:MAX_ANSWER].decode("utf-8", "replace").strip()
    first = text.split("\n", 1)[0]
    return (0 if first == "ok" else 1), text


def _answer(upstream: str) -> bytes:
    """One request upstream, its answer as it came (bounded)."""
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(TIMEOUT)
    try:
        connection.connect(upstream)
        connection.sendall(REQUEST)
        connection.shutdown(socket.SHUT_WR)
        answer = b""
        while len(answer) <= MAX_ANSWER:
            chunk = connection.recv(4096)
            if not chunk:
                break
            answer += chunk
        return answer[:MAX_ANSWER]
    except OSError as error:
        return f"{UNAVAILABLE}: {error}\n".encode()
    finally:
        connection.close()


def relay(upstream: str, path: str) -> None:
    """Root's, from the entrypoint: offer `path` to everyone in the sandbox,
    and pass each connection on as one request to `upstream`."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.parent.chmod(0o755)
    if target.is_symlink() or target.exists():
        target.unlink()
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    target.chmod(0o666)
    listener.listen(RELAY_CLIENTS)
    slots = threading.BoundedSemaphore(RELAY_CLIENTS)

    def serve(connection: socket.socket) -> None:
        try:
            # Read to its end and dropped: never passed on, but left unread
            # it would reset the connection before the answer arrives.
            connection.settimeout(RELAY_READ_TIMEOUT)
            dropped = 0
            while dropped <= RELAY_MAX_READ:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                dropped += len(chunk)
            connection.settimeout(TIMEOUT)
            connection.sendall(_answer(upstream))
        except OSError:
            pass
        finally:
            connection.close()
            slots.release()

    while True:
        connection, _ = listener.accept()
        if not slots.acquire(blocking=False):
            connection.close()
            continue
        threading.Thread(target=serve, args=(connection,), daemon=True).start()


def main(args: list[str]) -> int:
    if len(args) == 3 and args[0] == "--relay":  # noqa: PLR2004
        relay(args[1], args[2])
        return 0
    if args not in ([], ["--background"]):
        print("usage: agbox-fetch [--background]", file=sys.stderr)
        return 2
    if args:
        # The hook's commit returns at once; the answer is no one's to read.
        if os.fork():
            return 0
        os.setsid()
        null = os.open(os.devnull, os.O_RDWR)
        for stream in (0, 1, 2):
            os.dup2(null, stream)
        code, _ = ask()
        os._exit(code)
    code, text = ask()
    print(text, file=sys.stdout if code == 0 else sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
