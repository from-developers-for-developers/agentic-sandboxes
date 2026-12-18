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

Runs on the image's own python3: standard library only, Python 3.7 syntax.
"""

from __future__ import annotations

import os
import socket
import sys
from pathlib import Path

SOCKET = "/run/agbox/requests.sock"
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


def main(args: list[str]) -> int:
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
