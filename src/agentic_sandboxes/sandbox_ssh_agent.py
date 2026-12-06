# SPDX-License-Identifier: GPL-3.0-or-later
"""agbox's SSH agent filter, installed in the sandbox image as
/usr/local/bin/agbox-ssh-agent.

The host's SSH agent is mounted where only root
can reach it. This filter, started by the entrypoint as root with no
capability but reading that socket, offers the agent user a socket of its
own that answers two requests: list the keys (only those `ssh_agent:`
allows) and sign with one of them. Everything else (adding or removing keys,
locking, extensions) is refused, so the agent can use the allowed keys while
the sandbox runs, and nothing more.

  agbox-ssh-agent serve UPSTREAM LISTEN FINGERPRINT...
  agbox-ssh-agent wait LISTEN     return once the filter accepts connections

Runs on the image's own python3: standard library only, Python 3.7 syntax.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import socket
import struct
import sys
import threading
import time
from pathlib import Path

# Message numbers (draft-miller-ssh-agent).
FAILURE = 5
REQUEST_IDENTITIES = 11
IDENTITIES_ANSWER = 12
SIGN_REQUEST = 13
# An identities answer starts with its type byte and the key count.
IDENTITIES_HEADER = 5

MAX_MESSAGE = 256 * 1024  # far above any real key list or signing request
WAIT_SECONDS = 10


def fingerprint(blob: bytes) -> str:
    """OpenSSH's SHA256 fingerprint of a public key blob."""
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode()
    return "SHA256:" + digest.rstrip("=")


def _read_exactly(conn: socket.socket, size: int) -> bytes | None:
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def read_message(conn: socket.socket) -> bytes | None:
    """One message (type byte and contents), or None at end or when too big."""
    head = _read_exactly(conn, 4)
    if head is None:
        return None
    (size,) = struct.unpack(">I", head)
    if size < 1 or size > MAX_MESSAGE:
        return None
    return _read_exactly(conn, size)


def frame(message: bytes) -> bytes:
    return struct.pack(">I", len(message)) + message


def _string(data: bytes, offset: int) -> tuple:
    """An SSH string at offset: (its bytes, the offset after it)."""
    if offset + 4 > len(data):
        raise ValueError("truncated")
    (size,) = struct.unpack(">I", data[offset : offset + 4])
    end = offset + 4 + size
    if end > len(data):
        raise ValueError("truncated")
    return data[offset + 4 : end], end


def filter_identities(answer: bytes, allowed: frozenset) -> bytes:
    """The upstream identities answer with only the allowed keys in it."""
    if not answer or answer[0] != IDENTITIES_ANSWER or len(answer) < IDENTITIES_HEADER:
        return bytes([FAILURE])
    (count,) = struct.unpack(">I", answer[1:IDENTITIES_HEADER])
    offset = IDENTITIES_HEADER
    kept = []
    for _ in range(count):
        blob, offset = _string(answer, offset)
        comment, offset = _string(answer, offset)
        if fingerprint(blob) in allowed:
            kept.append((blob, comment))
    body = b"".join(
        struct.pack(">I", len(b)) + b + struct.pack(">I", len(c)) + c for b, c in kept
    )
    return bytes([IDENTITIES_ANSWER]) + struct.pack(">I", len(kept)) + body


def sign_key_allowed(request: bytes, allowed: frozenset) -> bool:
    try:
        blob, _ = _string(request, 1)
    except ValueError:
        return False
    return fingerprint(blob) in allowed


def answer(request: bytes, upstream_path: str, allowed: frozenset) -> bytes:
    """The reply to one request from the sandbox."""
    kind = request[0]
    if kind == SIGN_REQUEST and not sign_key_allowed(request, allowed):
        return bytes([FAILURE])
    if kind not in (REQUEST_IDENTITIES, SIGN_REQUEST):
        return bytes([FAILURE])
    upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        upstream.connect(upstream_path)
        upstream.sendall(frame(request))
        reply = read_message(upstream)
    except OSError:
        reply = None
    finally:
        upstream.close()
    if reply is None:
        return bytes([FAILURE])
    if kind == REQUEST_IDENTITIES:
        try:
            return filter_identities(reply, allowed)
        except ValueError:
            return bytes([FAILURE])
    return reply


def handle(conn: socket.socket, upstream_path: str, allowed: frozenset) -> None:
    try:
        while True:
            request = read_message(conn)
            if request is None:
                return
            conn.sendall(frame(answer(request, upstream_path, allowed)))
    except OSError:
        return
    finally:
        conn.close()


def serve(upstream_path: str, listen_path: str, allowed: frozenset) -> None:
    with contextlib.suppress(FileNotFoundError):
        Path(listen_path).unlink()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(listen_path)
    # The agent user connects; it can't reach the upstream socket itself.
    Path(listen_path).chmod(0o666)
    server.listen(16)
    while True:
        conn, _ = server.accept()
        threading.Thread(
            target=handle, args=(conn, upstream_path, allowed), daemon=True
        ).start()


def wait(listen_path: str) -> int:
    end = time.time() + WAIT_SECONDS
    while time.time() < end:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.connect(listen_path)
            return 0
        except OSError:
            time.sleep(0.05)
        finally:
            probe.close()
    sys.stderr.write("agbox: the SSH agent filter did not start\n")
    return 1


def main(argv: list) -> int:
    if len(argv) >= 4 and argv[0] == "serve":  # noqa: PLR2004
        serve(argv[1], argv[2], frozenset(argv[3:]))
        return 0
    if len(argv) == 2 and argv[0] == "wait":  # noqa: PLR2004
        return wait(argv[1])
    sys.stderr.write(__doc__ or "")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
