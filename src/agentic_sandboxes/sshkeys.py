# SPDX-License-Identifier: GPL-3.0-or-later
"""SSH keys on this machine, for `agbox init` to offer as the agent's.

Finds the SSH agents running here (your usual one, and those of password
managers that serve SSH keys: 1Password, Bitwarden, Secretive), the public
keys they hold and the `.pub` files in ~/.ssh, and makes a new key for a
project: in 1Password through its `op` command, else a key file added to
your usual agent. Only public keys leave this module; private keys stay in
the agent, in 1Password or in ~/.ssh.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .errors import AgboxError
from .sshagent import identity_agent, parse_public

# Waiting longer than this for an agent to list its keys: it is not answering.
LIST_TIMEOUT = 5
ONEPASSWORD = "1Password"
# Where apps that serve SSH keys listen, by app, relative to your home folder.
APP_SOCKETS = (
    (ONEPASSWORD, "Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"),
    (ONEPASSWORD, ".1password/agent.sock"),
    (
        "Bitwarden",
        "Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock",
    ),
    ("Bitwarden", ".bitwarden-ssh-agent.sock"),
    (
        "Secretive",
        "Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh",
    ),
)
YOUR_AGENT = "your SSH agent"


@dataclass(frozen=True)
class Agent:
    name: str  # an app's name, or YOUR_AGENT
    socket: Path
    usual: bool  # the one ssh here uses (IdentityAgent, else SSH_AUTH_SOCK)
    # Found through SSH_AUTH_SOCK, whose path may change at each login (macOS:
    # /private/tmp/com.apple.launchd.…): named by the variable, not the path.
    from_env: bool = False


@dataclass(frozen=True)
class PublicKey:
    line: str  # "type base64", what agbox.yaml lists
    comment: str
    fingerprint: str


def agents() -> list[Agent]:
    """The SSH agents listening here, the usual one first."""
    home = Path.home()
    # The usual one as ssh (and agbox's ssh_agent) picks it: IdentityAgent,
    # else SSH_AUTH_SOCK; an IdentityAgent that isn't running means none is.
    # The other is still offered, as a socket to name.
    configured = identity_agent()
    from_env = _socket(os.environ.get("SSH_AUTH_SOCK"))
    named = [_socket(configured), from_env]
    sockets = [s for s in named if s is not None]
    first = _socket(configured) if configured else from_env
    usual = first.resolve() if first is not None else None
    env_real = from_env.resolve() if from_env is not None else None
    apps: dict[Path, tuple[str, Path]] = {}
    for name, relative in APP_SOCKETS:
        socket = _socket(str(home / relative))
        if socket is not None:
            apps.setdefault(socket.resolve(), (name, socket))
    found: list[Agent] = []
    seen: set[Path] = set()
    for socket in sockets + [socket for _, socket in apps.values()]:
        real = socket.resolve()
        if real in seen:
            continue
        seen.add(real)
        name = apps[real][0] if real in apps else YOUR_AGENT
        found.append(Agent(name, socket, real == usual, real == env_real))
    return sorted(found, key=lambda a: not a.usual)


def agent_keys(agent: Agent) -> list[PublicKey]:
    """The public keys `agent` holds; none when it doesn't answer."""
    try:
        result = subprocess.run(
            ["ssh-add", "-L"],
            capture_output=True,
            text=True,
            timeout=LIST_TIMEOUT,
            env={**os.environ, "SSH_AUTH_SOCK": str(agent.socket)},
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:  # 1: no keys; 2: no agent there
        return []
    return parse_lines(result.stdout)


def key_files(ssh_dir: Path | None = None) -> list[tuple[Path, PublicKey]]:
    """The public key files in ~/.ssh, by name."""
    folder = ssh_dir or Path.home() / ".ssh"
    found = []
    for path in sorted(folder.glob("*.pub")) if folder.is_dir() else []:
        try:
            keys = parse_lines(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if keys:
            found.append((path, keys[0]))
    return found


def parse_lines(text: str) -> list[PublicKey]:
    """The public keys in `ssh-add -L` output or a .pub file; other lines are
    skipped."""
    keys = []
    for line in text.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 2:  # noqa: PLR2004
            continue
        try:
            key = parse_public(line, "a key")
        except AgboxError:
            continue
        assert key.public is not None
        comment = parts[2].strip() if len(parts) > 2 else ""  # noqa: PLR2004
        keys.append(PublicKey(key.public, comment, key.fingerprint))
    return keys


def onepassword_cli() -> bool:
    return shutil.which("op") is not None


def create_in_onepassword(title: str) -> PublicKey:
    """A new ed25519 key made inside 1Password, in your default vault; the
    private key never leaves it."""
    try:
        result = subprocess.run(
            [
                "op",
                "item",
                "create",
                "--category=SSH Key",
                "--ssh-generate-key=ed25519",
                f"--title={title}",
                "--format=json",
            ],
            stdout=subprocess.PIPE,  # 1Password may ask to unlock: keep the terminal
            text=True,
            check=False,
        )
    except OSError as error:
        raise AgboxError(f"could not run 1Password's `op`: {error}") from None
    if result.returncode != 0:
        raise AgboxError("1Password did not create the key (see its message above)")
    key = onepassword_public_key(result.stdout)
    if key is None:
        raise AgboxError("1Password created the key but did not show its public key")
    return key


def onepassword_public_key(output: str) -> PublicKey | None:
    """The public key in `op item create --format=json` output."""
    try:
        item = json.loads(output)
    except ValueError:
        return None
    for field in item.get("fields", []) if isinstance(item, dict) else []:
        if isinstance(field, dict) and (
            field.get("id") == "public_key" or field.get("label") == "public key"
        ):
            keys = parse_lines(str(field.get("value", "")))
            if keys:
                return keys[0]
    return None


def new_key_path(name: str, ssh_dir: Path | None = None) -> Path:
    """~/.ssh/agbox-<name>, made safe for a file name, unused (nor its .pub)."""
    folder = ssh_dir or Path.home() / ".ssh"
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.") or "project"
    path = folder / f"agbox-{slug}"
    number = 2
    while path.exists() or path.with_name(path.name + ".pub").exists():
        path = folder / f"agbox-{slug}-{number}"
        number += 1
    return path


def create_file(path: Path, comment: str) -> PublicKey:
    """A new ed25519 key file at `path`; ssh-keygen asks for its passphrase."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        result = subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-f", str(path), "-C", comment],
            check=False,
        )
    except OSError as error:
        raise AgboxError(f"could not run ssh-keygen: {error}") from None
    keys = key_files_at(path.with_name(path.name + ".pub"))
    if result.returncode != 0 or not keys:
        raise AgboxError("ssh-keygen did not create the key (see its message above)")
    return keys[0]


def key_files_at(path: Path) -> list[PublicKey]:
    try:
        return parse_lines(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return []


def add_to_agent(private: Path, agent: Agent) -> bool:
    """`ssh-add` the key to `agent` (asking for its passphrase). On macOS the
    passphrase is kept in the Keychain, but the agent itself starts empty
    after a restart: agbox offers to add the key again at the next start."""
    args = ["ssh-add"]
    if sys.platform == "darwin":
        args.append("--apple-use-keychain")
    try:
        result = subprocess.run(
            [*args, str(private)],
            env={**os.environ, "SSH_AUTH_SOCK": str(agent.socket)},
            check=False,
        )
    except OSError:
        return False
    return result.returncode == 0


def _socket(raw: str | None) -> Path | None:
    if not raw:
        return None
    path = Path(raw).expanduser()
    try:
        return path if stat.S_ISSOCK(path.stat().st_mode) else None
    except OSError:
        return None
