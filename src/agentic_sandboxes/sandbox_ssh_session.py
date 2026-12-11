#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""agbox's SSH session start, installed in the sandbox image as
/usr/local/bin/agbox-ssh-session when `agbox enable ssh` is on, and always
run as `python3 -I /usr/local/bin/agbox-ssh-session`.

Every session an SSH app opens runs through it, as the agent user: sshd in the
sandbox runs it as its ForceCommand (`app-login`; the command is in
SSH_ORIGINAL_COMMAND), and agbox's gateway on the host runs it with
`docker exec … --from-gateway` (`gateway`), sending what the session is as a
header on standard input, before the session's own data:

    exec 12\\n<12 bytes of command>      sftp 0\\n      shell 0\\n

so the command never shows on a command line or in an environment. For the
gateway, the session runs in a process group of its own, whose number is
the first line it writes, so the gateway can stop all of it when the app's
channel or connection ends (stopping `docker exec` would only close its
input). It gives
the session the sandbox's own environment (the proxy, the placeholder login,
git and SSH settings), which sshd or `docker exec` would otherwise drop, then
runs what the app asked for: its command, the SFTP server, or a login shell.

Runs on the image's own python3: standard library only, Python 3.7 syntax.
"""

from __future__ import annotations

import contextlib
import os
import sys
from pathlib import Path

# The sandbox's main process: the environment agbox started it with.
MAIN_ENVIRON = "/proc/1/environ"
SFTP_PATH_FILE = "/etc/agbox/ssh/sftp-server"
# What sshd sets for this session, kept as it is.
OWN = (
    "SSH_ORIGINAL_COMMAND",
    "SSH_CONNECTION",
    "SSH_CLIENT",
    "SSH_TTY",
    "TERM",
)
# Only meaningful while the sandbox starts.
SKIPPED = ("AGBOX_SET_UP",)
KINDS = ("exec", "sftp", "shell")
LONGEST_HEADER = 32


class SessionError(Exception):
    pass


def sandbox_environment() -> dict[str, str]:
    try:
        raw = Path(MAIN_ENVIRON).read_bytes()
    except OSError as error:
        # Without it the session would run without the proxy's settings and
        # the placeholder login: refuse rather than run differently.
        raise SessionError(
            f"the sandbox's environment can't be read ({error})"
        ) from None
    found = {}
    for entry in raw.split(b"\0"):
        name, sep, value = entry.partition(b"=")
        if sep and name:
            found[name.decode("utf-8", "replace")] = value.decode("utf-8", "replace")
    if not found:
        raise SessionError("the sandbox's environment is empty")
    return found


def _read_exactly(count: int) -> bytes:
    data = b""
    while len(data) < count:
        piece = os.read(0, count - len(data))
        if not piece:
            raise SessionError("the session's header was cut short")
        data += piece
    return data


def read_header() -> tuple[str, str | None]:
    """The gateway's header, read byte by byte so nothing after it is taken
    from what the session itself reads."""
    line = b""
    while not line.endswith(b"\n"):
        if len(line) > LONGEST_HEADER:
            raise SessionError("the session's header is malformed")
        line += _read_exactly(1)
    kind, _, size = line[:-1].decode("ascii", "replace").partition(" ")
    if kind not in KINDS or not size.isdigit():
        raise SessionError("the session's header is malformed")
    command = _read_exactly(int(size)).decode("utf-8", "replace")
    return kind, (command if kind == "exec" else None)


def sftp_server() -> str:
    return Path(SFTP_PATH_FILE).read_text().strip()


def main(argv: list[str]) -> None:
    gateway = argv == ["--from-gateway"]
    if gateway:
        kind, command = read_header()
    elif not argv:
        command = os.environ.get("SSH_ORIGINAL_COMMAND") or None
        kind = "exec" if command else "shell"
        # sshd gives a SFTP request as the server's configured path.
        if command is not None and command in ("internal-sftp", sftp_server()):
            kind = "sftp"
    else:
        raise SessionError("unexpected arguments")
    environment = sandbox_environment()
    for name, value in environment.items():
        if name not in OWN and name not in SKIPPED:
            os.environ[name] = value
    for name in SKIPPED:
        os.environ.pop(name, None)
    if gateway:
        with contextlib.suppress(OSError):  # leads its group already
            os.setsid()
        os.write(1, b"%d\n" % os.getpgrp())
    if kind == "sftp":
        server = sftp_server()
        os.execv(server, [server])
    if kind == "exec":
        assert command is not None
        os.execv("/bin/bash", ["bash", "-c", command])
    os.execv("/bin/bash", ["-bash"])


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, SessionError) as error:
        sys.exit(f"agbox: the SSH session could not start: {error}")
