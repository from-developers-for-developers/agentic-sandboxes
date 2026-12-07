# SPDX-License-Identifier: GPL-3.0-or-later
"""`ssh_agent:` on the host: which keys the sandbox may use from your SSH
agent, and where that agent listens.

Each entry is a public key (an `ssh-ed25519 AAAA…` line, or the path of a
`.pub` file) or a `SHA256:` fingerprint. Public keys are also handed to ssh
in the sandbox, so it offers exactly those keys and an agent that asks
before each use asks about the right one at once.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import Config, ConfigError, checked_source

FINGERPRINT = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
# The listening socket the filter offers inside the sandbox, and where the
# host's socket is mounted (a folder only root can enter).
SOCKET_TARGET = "/run/agbox-ssh/agent.sock"
UPSTREAM_TARGET = "/run/agbox-ssh-host/agent.sock"


@dataclass(frozen=True)
class Key:
    fingerprint: str
    public: str | None  # "type base64", when given as a public key


def fingerprint(blob: bytes) -> str:
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode()
    return "SHA256:" + digest.rstrip("=")


def parse_public(line: str, what: str) -> Key:
    parts = line.split()
    if len(parts) < 2:  # noqa: PLR2004
        raise ConfigError(f"ssh_agent: {what} is not a public key")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        raise ConfigError(f"ssh_agent: {what} is not a public key") from None
    # The blob starts with its own key type: a mismatch is not a key.
    key_type = blob[4 : 4 + int.from_bytes(blob[:4], "big")].decode(errors="replace")
    if key_type != parts[0]:
        raise ConfigError(f"ssh_agent: {what} is not a public key")
    return Key(fingerprint(blob), f"{parts[0]} {parts[1]}")


def _outside_folder(path: Path, config: Config, what: str) -> Path:
    """A host path agbox reads for ssh_agent, refused inside the folder: the
    agent could swap the key there for another of yours, or the socket for
    its own."""
    path = checked_source(path, config.root, what)
    real_root = config.root.resolve()
    if path == real_root or real_root in path.parents:
        raise ConfigError(
            f"{what} is inside this folder, where the agent can change it; keep "
            "it outside"
        )
    return path


def keys(config: Config) -> list[Key]:
    """The allowed keys, in the order given; refused when one is unreadable."""
    result: list[Key] = []
    for entry in config.ssh_agent:
        text = entry.strip()
        if FINGERPRINT.match(text):
            result.append(Key(text, None))
        elif text.startswith(("ssh-", "ecdsa-", "sk-")):
            result.append(parse_public(text, f"`{text[:40]}…`"))
        else:
            path = Path(text).expanduser()
            if not path.is_absolute():
                path = config.config_dir / path
            path = _outside_folder(path, config, f"ssh_agent: `{text}`")
            if path.suffix != ".pub":
                raise ConfigError(
                    f"ssh_agent: `{text}` must be a public key (.pub), a public key "
                    "line or a SHA256: fingerprint; never the private key"
                )
            try:
                line = path.read_text(encoding="utf-8").strip()
            except OSError as error:
                raise ConfigError(
                    f"ssh_agent: `{text}`: {error.strerror or error}"
                ) from None
            result.append(parse_public(line, f"`{text}`"))
    return result


def identity_agent() -> str | None:
    """IdentityAgent from your ssh configuration, as ssh would use it."""
    try:
        out = subprocess.run(
            ["ssh", "-G", "agbox.invalid"],
            capture_output=True,
            text=True,
            timeout=10,
            cwd=Path.home(),
            check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        name, _, value = line.partition(" ")
        if name.lower() == "identityagent":
            value = value.strip().strip('"')
            if value.lower() == "none":
                return None
            if value == "SSH_AUTH_SOCK":
                return os.environ.get("SSH_AUTH_SOCK")
            return value
    return None


def socket_path(config: Config) -> Path:
    """The host agent's socket: `ssh_agent_socket`, else IdentityAgent in your
    ssh configuration, else SSH_AUTH_SOCK. Refused when it is not a socket."""
    if config.ssh_agent_socket == "SSH_AUTH_SOCK":  # as in ssh's IdentityAgent
        raw, source = os.environ.get("SSH_AUTH_SOCK", ""), "SSH_AUTH_SOCK"
    elif config.ssh_agent_socket:
        raw, source = config.ssh_agent_socket, "ssh_agent_socket"
    else:
        found = identity_agent()
        if found:
            raw, source = found, "IdentityAgent in your ssh configuration"
        else:
            raw, source = os.environ.get("SSH_AUTH_SOCK", ""), "SSH_AUTH_SOCK"
    if not raw:
        raise ConfigError(
            "ssh_agent: no SSH agent found (no IdentityAgent in your ssh "
            "configuration, no SSH_AUTH_SOCK); set `ssh_agent_socket`"
        )
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = config.config_dir / path
    path = _outside_folder(path, config, f"the SSH agent socket ({source})")
    try:
        is_socket = stat.S_ISSOCK(path.stat().st_mode)
    except OSError:
        is_socket = False
    if not is_socket:
        raise ConfigError(
            f"ssh_agent: {path} ({source}) is not a running SSH agent's socket; "
            "start your SSH agent or set `ssh_agent_socket`"
        )
    return path
