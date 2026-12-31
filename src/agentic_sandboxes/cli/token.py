# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox token`: the agent's token, kept on this machine for the sandbox's
proxy to add; the agent never holds it. Git's credentials are `agbox auth`.

  agbox token                         whether it is stored, and its kind
  agbox token set|clear [AGENT]       the agent's (default: claude)
  agbox token setup [AGENT]           sign in in a throwaway container of
                                      agbox's own image (the agent's CLI alone)
                                      and store the token printed

The stored secret's start says its kind (agents.Credential.kinds): for
Claude, a subscription token from `claude setup-token` or an Anthropic API
key; for Codex, a ChatGPT login of agbox's own or an OpenAI API key. One agbox
doesn't recognise is refused.
"""

from __future__ import annotations

import contextlib
import fcntl
import getpass
import io
import os
import pty
import re
import secrets
import select
import shutil
import struct
import subprocess
import sys
import tarfile
import termios
import tty
from pathlib import Path
from typing import BinaryIO

from .. import chatgptlogin, credentials, docker, generate
from ..agents import Agent, Credential, CredentialKind
from ..errors import AgboxError
from ..tokenswap import Rule, Swapper
from . import sandbox

ACTIONS = ("set", "setup", "clear")
# What a token's characters after its kind's prefix are shown as while the
# container's output passes through to you.
HIDDEN = b"-hidden-by-agbox"
# The container's terminal: wide, so its output never wraps the token.
SETUP_COLUMNS = 256
# How much of the container's output is kept to find the token in.
OUTPUT_KEPT = 1 << 20
# Terminal escape sequences (CSI, OSC), taken out before the token is looked for.
_ESCAPES = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def command(words: list[str], start: Path) -> int:
    action = words[0] if words and words[0] in ACTIONS else None
    target = words[1:] if action else words
    if target[:1] == ["git"]:
        raise AgboxError(
            "git's tokens are `auth` entries now: `agbox auth set NAME` (see "
            "auth and git.access in agbox.yaml)"
        )
    if len(target) > 1:
        raise AgboxError("usage: agbox token [set|setup|clear] [AGENT]")
    agent = _agent(target[0] if target else "claude")
    if action == "set":
        return _set(agent)
    if action == "setup":
        return setup(agent)
    if action == "clear":
        if credentials.clear(agent.name):
            print(f"agbox: removed {agent.title}'s token")
        else:
            print(f"agbox: no token of {agent.title}'s was stored")
        return 0
    return _status(agent)


def _agent(name: str) -> Agent:
    agent = sandbox.known_agent(name)
    if agent.credential is None:
        raise AgboxError(f"{agent.title}'s login can't be kept on this machine")
    return agent


def store(agent: Agent, text: str) -> CredentialKind:
    """Store the agent's token after checking it is of a kind its API takes;
    the kind it is."""
    assert agent.credential is not None
    token = credentials.checked(text)
    kind = agent.credential.kind_of(token)
    if kind is None:
        raise AgboxError(
            f"that is not a {agent.credential.accepted()}, so agbox can't tell "
            f"how to send it; nothing was stored. {agent.credential.how_to_get}"
        )
    credentials.store(agent.name, token)
    return kind


def _set(agent: Agent) -> int:
    if sys.stdin.isatty():
        text = getpass.getpass(f"agbox: {agent.title}'s token or API key (not shown): ")
    else:
        text = sys.stdin.readline()
    kind = store(agent, text)
    print(f"agbox: stored {agent.title}'s {kind.title} on this machine")
    return 0


def _status(agent: Agent) -> int:
    assert agent.credential is not None
    token = credentials.load(agent.name)
    kind = agent.credential.kind_of(token) if token else None
    if token is None:
        shown = f"not stored; {agent.credential.how_to_get}"
    elif kind is None:
        shown = (
            f"stored, but not a {agent.credential.accepted()}: store another; "
            f"{agent.credential.how_to_get}"
        )
    else:
        shown = f"stored ({kind.title})"
    print(f"agbox: {agent.title}'s token is {shown}")
    return 0 if kind is not None else 1


def setup(agent: Agent) -> int:
    """`agbox token setup`: the agent's setup command (`claude setup-token`) in
    a throwaway container of agbox's own sign-in image (ensure_image), its
    token taken from what it prints and stored, never shown."""
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise AgboxError("`agbox token setup` signs you in: run it in a terminal")
    kind = setup_here(agent, ensure_image(agent))
    print(f"agbox: stored {agent.title}'s {kind.title} on this machine")
    return 0


def ensure_image(agent: Agent) -> str:
    """The name of the image the setup command runs in, built first when it
    is missing or out of date: agbox's default base with the agent's CLI
    alone (generate.setup_dockerfile), never a folder's own image or
    `sandbox.install`, which would run with the network open while the
    token is printed."""
    docker.require_docker()
    image = generate.setup_image_name(agent)
    _, digest = generate.setup_dockerfile(agent)
    labels = docker.image_labels(image)
    if labels is None or labels.get("agbox.recipe") != digest:
        print(f"agbox: building {image} for the sign-in", flush=True)
        if not docker.build_context(image, generate.write_setup_context(agent)):
            raise AgboxError(
                f"{image} could not be built; see the output above, then "
                "`agbox token setup` again"
            )
    return image


def setup_here(agent: Agent, image: str) -> CredentialKind:
    """setup_in this terminal."""
    sys.stdout.flush()
    return setup_in(agent, image, sys.stdin.fileno(), sys.stdout.buffer)


def setup_in(
    agent: Agent, image: str, stdin: int | None, out: BinaryIO
) -> CredentialKind:
    """Run the agent's setup command in a throwaway container of `image`,
    the terminal's input (`stdin`, None: none) passed to it and its output to
    `out`, every token in it hidden; store the token it printed."""
    credential = agent.credential
    if credential is None or not credential.setup:
        raise AgboxError(f"{agent.title} has no command that prints a token")
    if credential.setup_file:
        return _signed_in(agent, image, stdin, out)
    rules = [
        Rule(k.prefix.encode(), k.prefix.encode() + HIDDEN) for k in credential.kinds
    ]
    output, code = _run_hidden(container_command(agent, image), stdin, out, rules)
    token = token_in(output, credential)
    if token is None:
        raise AgboxError(
            f"no {credential.kinds[0].title} came out of `{' '.join(credential.setup)}`"
            + (f" (it ended with {code})" if code else "")
            + f"; nothing was stored. {credential.how_to_get}"
        )
    return store(agent, token)


def _signed_in(
    agent: Agent, image: str, stdin: int | None, out: BinaryIO
) -> CredentialKind:
    """For a setup command that leaves the login in a file: it is taken from
    the container once the command ended, never printed, and the container
    removed whatever happens."""
    assert agent.credential is not None
    name = f"agbox-token-setup-{secrets.token_hex(6)}"
    command = " ".join(agent.credential.setup)
    try:
        _, code = _run_hidden(container_command(agent, image, name), stdin, out, [])
        if code != 0:
            raise AgboxError(
                f"`{command}` ended with {code}; nothing was stored. If ChatGPT "
                "refused the code, allow device code sign-in in its security "
                "settings, then try again"
            )
        copied = subprocess.run(
            [
                "docker",
                "cp",
                f"{name}:{generate.HOME}/{agent.credential.setup_file}",
                "-",
            ],
            capture_output=True,
        )
        if copied.returncode != 0:
            raise AgboxError(f"`{command}` left no login; nothing was stored")
        login = chatgptlogin.from_auth_file(_only_file(copied.stdout))
    finally:
        subprocess.run(
            ["docker", "rm", "--force", "--volumes", name], capture_output=True
        )
    return store(agent, login.text())


def _only_file(archive: bytes) -> str:
    """The one regular file of what `docker cp` answers with."""
    try:
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            member = tar.next()
            handle = tar.extractfile(member) if member and member.isreg() else None
            if handle is not None:
                return handle.read(OUTPUT_KEPT).decode("utf-8")
    except (tarfile.TarError, UnicodeDecodeError):
        pass
    raise AgboxError("the sign-in left no login agbox can read; nothing was stored")


def container_command(agent: Agent, image: str, name: str = "") -> list[str]:
    """`docker run` of the agent's setup command: removed when it ends (with
    `name`, by the caller, who takes a file from it first), as
    the image's unprivileged user with no capabilities, nothing of this
    machine mounted (no folder, no agbox state), past the image's entrypoint
    (no firewall or proxy: it reaches what Docker's default network does)."""
    assert agent.credential is not None
    program, *arguments = agent.credential.setup
    environment = {**agent.env, "TERM": os.environ.get("TERM") or "xterm-256color"}
    return [
        "docker",
        "run",
        *(["--name", name] if name else ["--rm"]),
        "-it",
        "--pull",
        "never",
        "--user",
        "agent",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--workdir",
        generate.HOME,
        "--entrypoint",
        program,
        *[f"--env={name}={value}" for name, value in environment.items()],
        image,
        *arguments,
    ]


def token_in(output: bytes, credential: Credential) -> str | None:
    """The last token of the setup command's kind in its output, escape
    sequences taken out; None: none."""
    prefix = re.escape(credential.kinds[0].prefix.encode())
    found = re.findall(prefix + rb"[A-Za-z0-9_-]+", _ESCAPES.sub(b"", output))
    return found[-1].decode("ascii") if found else None


def _run_hidden(
    argv: list[str], stdin: int | None, out: BinaryIO, rules: list[Rule]
) -> tuple[bytes, int]:
    """Run `argv` on a terminal of its own, passing `stdin` to it and what it
    writes to `out` with every token `rules` find hidden; (what it wrote, its
    exit code)."""
    if shutil.which(argv[0]) is None:
        raise AgboxError(f"{argv[0]} is not installed or not on PATH")
    master, slave = pty.openpty()
    rows = 40
    with contextlib.suppress(OSError):
        rows = os.get_terminal_size(stdin if stdin is not None else 0).lines
    fcntl.ioctl(
        slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, SETUP_COLUMNS, 0, 0)
    )
    try:
        process = subprocess.Popen(
            argv, stdin=slave, stdout=slave, stderr=slave, start_new_session=True
        )
    finally:
        os.close(slave)
    swapper = Swapper(rules)
    kept = bytearray()
    saved = None
    if stdin is not None and os.isatty(stdin):
        saved = termios.tcgetattr(stdin)
        tty.setraw(stdin)
    try:
        sources = [master] if stdin is None else [master, stdin]
        while True:
            ready, _, _ = select.select(sources, [], [])
            if master in ready:
                try:
                    data = os.read(master, 65536)
                except OSError:  # the terminal's other end closed
                    data = b""
                if not data:
                    break
                kept += data
                del kept[:-OUTPUT_KEPT]
                out.write(swapper.feed(data))
                out.flush()
            if stdin is not None and stdin in ready:
                typed = os.read(stdin, 4096)
                if typed:
                    os.write(master, typed)
                else:
                    sources.remove(stdin)
    finally:
        if saved is not None:
            assert stdin is not None
            termios.tcsetattr(stdin, termios.TCSADRAIN, saved)
        os.close(master)
        code = process.wait()
    return bytes(kept), code
