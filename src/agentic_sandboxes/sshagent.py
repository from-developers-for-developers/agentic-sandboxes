# SPDX-License-Identifier: GPL-3.0-or-later
"""SSH keys and agents on the host, for `auth:` entries (see auth.py):
public keys and their fingerprints, and where your ssh's agent listens.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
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
        raise ConfigError(f"{what} is not a public key")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        raise ConfigError(f"{what} is not a public key") from None
    # The blob starts with its own key type: a mismatch is not a key.
    key_type = blob[4 : 4 + int.from_bytes(blob[:4], "big")].decode(errors="replace")
    if key_type != parts[0]:
        raise ConfigError(f"{what} is not a public key")
    return Key(fingerprint(blob), f"{parts[0]} {parts[1]}")


def outside_folder(path: Path, config: Config, what: str) -> Path:
    """A host path agbox reads for an SSH key or agent, refused inside the folder: the
    agent could swap the key there for another of yours, or the socket for
    its own."""
    path = checked_source(path, config.mounted, what)
    for root in config.mounted:
        real_root = root.resolve()
        if path == real_root or real_root in path.parents:
            where = "this folder" if root == config.root else f"{root}"
            raise ConfigError(
                f"{what} is inside {where}, which the sandbox mounts and the agent "
                "can change; keep it outside"
            )
    return path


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
