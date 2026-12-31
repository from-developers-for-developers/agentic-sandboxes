#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""agbox's project setup, installed in the sandbox image as
/usr/local/bin/agbox-project-setup.

  agbox-project-setup COMMAND [ARG...]

Runs the commands of `sandbox.setup` (`npm ci`, a build), then becomes COMMAND,
the agent. The entrypoint starts it as the agent's user, once the firewall and
the proxy are in place: the commands can do what the agent can, and no more,
since the agent can change the files and scripts they use.

They run when they never finished in this clone, or when something they depend
on changed since: the commands, agent.env, the image, the dependency files git
tracks (WATCHED), the files the commands name. The clone keeps the record of
that (RECORD, in its .git), so it goes when the clone goes. The agent can
change it, which decides nothing but whether its own commands run again.

One that fails stops the rest, never the session: the user sees it, its output
is kept in REPORT, and the agent is told when agbox started the session
(TELL). It is tried again at the next start.

Runs on the image's own python3: standard library only, Python 3.7 syntax.
"""

from __future__ import annotations

import contextlib
import fcntl
import fnmatch
import hashlib
import json
import os
import select
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

# What to run, from agbox on the host (projectsetup.py), mounted read-only.
TARGET = "/run/agbox/project-setup.json"
RECORD = ".git/agbox-setup.json"
LOCK = ".git/agbox-setup.lock"
# What a failed command printed, for the agent to read.
REPORT = "/tmp/agbox-setup.log"
REPORT_BYTES = 64 * 1024
# How the agent is told of a failure: TELL_ADD, in the message agbox already
# starts it with (the last argument); TELL_NEW and how the message starts
# (selfanalysis.prompt), in a message of its own; not set: it isn't (a session
# with arguments of the user's, a shell).
TELL = "AGBOX_SETUP_TELL"
TELL_ADD = "add"
TELL_NEW = "new "
SHOWN = 200
# Seconds a command that ended may still have its output read: one it left
# running in the background keeps the output open.
DRAIN = 1.0
STOP_WAIT = 5.0

# Files that say what a project depends on, by name, wherever git tracks them.
WATCHED = (
    ".node-version",
    ".nvmrc",
    ".python-version",
    ".ruby-version",
    ".tool-versions",
    "Cargo.lock",
    "Cargo.toml",
    "Gemfile",
    "Gemfile.lock",
    "Pipfile",
    "Pipfile.lock",
    "build.gradle",
    "build.gradle.kts",
    "bun.lock",
    "bun.lockb",
    "composer.json",
    "composer.lock",
    "deno.lock",
    "environment.yml",
    "go.mod",
    "go.sum",
    "go.work",
    "gradle.lockfile",
    "mix.exs",
    "mix.lock",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "package.json",
    "pdm.lock",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "poetry.lock",
    "pom.xml",
    "pubspec.lock",
    "pubspec.yaml",
    "pyproject.toml",
    "requirements*.txt",
    "setup.cfg",
    "setup.py",
    "uv.lock",
    "yarn.lock",
)


class FailedError(Exception):
    """A command that failed: which, how it ended, the end of its output."""

    def __init__(self, command: str, code: int, output: bytes) -> None:
        super().__init__(command)
        self.command = command
        self.code = code
        self.output = output


def say(text: str) -> None:
    sys.stderr.write(f"agbox: {text}\n")
    sys.stderr.flush()


def one_line(command: str) -> str:
    line = "".join(c if c.isprintable() else " " for c in command)
    line = " ".join(line.split())
    return line if len(line) <= SHOWN else line[: SHOWN - 1] + "…"


# ---- whether they have to run


def tracked(clone: str) -> list[str]:
    """The dependency files git tracks in a clone."""
    try:
        result = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-C", clone, "ls-files", "-z"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except OSError:
        return []
    names = [os.fsdecode(name) for name in result.stdout.split(b"\0") if name]
    return [
        str(Path(clone) / name)
        for name in names
        if any(fnmatch.fnmatchcase(Path(name).name, w) for w in WATCHED)
    ]


def named(commands: list[str], folder: str) -> list[str]:
    """The files the commands name, such as a script of the project's."""
    found = []
    for command in commands:
        try:
            words = shlex.split(command, comments=True)
        except ValueError:
            words = command.split()
        for word in words:
            path = Path(folder) / word.rstrip(";")
            with contextlib.suppress(OSError, ValueError):
                if path.is_file():
                    found.append(str(path))
    return found


def fingerprint(data: dict[str, Any]) -> str:
    """What the commands depend on, as one hash."""
    paths = set(named(data["commands"], data["folder"]))
    for clone in data["clones"]:
        paths.update(tracked(clone))
    contents = {}
    for path in sorted(paths):
        try:
            contents[path] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        except OSError:
            contents[path] = ""
    record = [data["commands"], data["env"], data["image"], contents]
    text = json.dumps(record, sort_keys=True)
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def recorded(path: Path) -> str | None:
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    done = found.get("done") if isinstance(found, dict) else None
    return done if isinstance(done, str) else None


# ---- running them


def run(command: str, env: dict[str, str], folder: str) -> None:
    """One command, its output shown as it comes; FailedError when it fails.
    It reads nothing from the terminal: no one may be there to answer."""
    process = subprocess.Popen(
        ["sh", "-ec", command],
        cwd=folder,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    assert process.stdout is not None
    output = process.stdout.fileno()
    tail = b""
    ended = None
    try:
        while ended is None or time.monotonic() - ended < DRAIN:
            if ended is None and process.poll() is not None:
                ended = time.monotonic()
            if not select.select([output], [], [], 0.1)[0]:
                if ended is not None:
                    break
                continue
            data = os.read(output, 65536)
            if not data:
                break
            sys.stderr.buffer.write(data)
            sys.stderr.buffer.flush()
            tail = (tail + data)[-REPORT_BYTES:]
        code = process.wait()
    except BaseException:
        # Ctrl+C reached the command too: give it a moment to end by itself.
        try:
            process.wait(STOP_WAIT)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            process.kill()
        raise
    finally:
        process.stdout.close()
    if code != 0:
        raise FailedError(command, code if code > 0 else 128 - code, tail)


def set_up(data: dict[str, Any]) -> None:
    """Run the commands if they have to; FailedError when one fails."""
    # The first clone's: the main folder's, or in a folder of repositories,
    # which isn't cloned itself, the first project's.
    home = Path(data["clones"][0])
    record = home / RECORD
    if recorded(record) == fingerprint(data):
        return
    if data["busy"]:
        say(
            "sandbox.setup has to run again, but another session is at work in "
            "this clone: it runs at the next start without one"
        )
        return
    with (home / LOCK).open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            say("sandbox.setup is running in another session: not waiting for it")
            return
        # Half done counts as not done, also for files as they were before.
        with contextlib.suppress(FileNotFoundError):
            record.unlink()
        env = {k: v for k, v in os.environ.items() if k != TELL}
        env.update(data["env"])
        say("setting up the project (sandbox.setup; Ctrl+C skips it)")
        began = time.monotonic()
        for command in data["commands"]:
            say("$ " + one_line(command))
            run(command, env, data["folder"])
        # As the commands left the files: `npm install` may write its lock.
        fresh = record.with_name(record.name + ".new")
        fresh.write_text(json.dumps({"done": fingerprint(data)}), encoding="utf-8")
        fresh.replace(record)
        took = round(time.monotonic() - began)
        say(f"the project is set up ({took} s)")


def failed(error: FailedError, argv: list[str], tell: str | None) -> list[str]:
    """Say it, keep the output, and return the session's command, with what
    the agent is told in it."""
    shown = one_line(error.command)
    with contextlib.suppress(OSError):
        Path(REPORT).write_bytes(
            f"$ {error.command}\n".encode("utf-8", "replace")
            + error.output
            + f"\n(ended with code {error.code})\n".encode()
        )
    say(
        f"sandbox.setup failed: `{shown}` ended with code {error.code}; the "
        "commands after it did not run, and the next start tries again. The "
        f"session goes on; the output is in {REPORT} in the sandbox"
    )
    what = (
        f"the project's setup (sandbox.setup) failed: `{shown}` ended with code "
        f"{error.code}, and the commands after it did not run. Its output is in "
        f"{REPORT}: find the cause and propose a fix."
    )
    if tell == TELL_ADD:
        return [*argv[:-1], argv[-1].rstrip(".") + ". Also: " + what]
    if tell and tell.startswith(TELL_NEW):
        return [*argv, tell[len(TELL_NEW) :] + what]
    return argv


def main(argv: list[str]) -> None:
    if not argv:
        sys.exit("usage: agbox-project-setup COMMAND [ARG...]")
    # The entrypoint's shell ignores it, and so would the commands.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    tell = os.environ.pop(TELL, None)
    try:
        set_up(json.loads(Path(TARGET).read_text(encoding="utf-8")))
    except FailedError as error:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        argv = failed(error, argv, tell)
    except KeyboardInterrupt:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        say("sandbox.setup stopped; the next start runs it again")
    except (OSError, ValueError, KeyError) as error:
        say(f"sandbox.setup could not run ({error}); going on")
    # Python ignores the last two; the agent starts with all at their defaults.
    for name in ("SIGINT", "SIGPIPE", "SIGXFSZ"):
        signal.signal(getattr(signal, name), signal.SIG_DFL)
    try:
        os.execvp(argv[0], argv)
    except OSError as error:
        sys.exit(f"agbox: {argv[0]}: {error.strerror}")


if __name__ == "__main__":
    main(sys.argv[1:])
