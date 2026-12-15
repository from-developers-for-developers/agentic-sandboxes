# SPDX-License-Identifier: GPL-3.0-or-later
"""SSH keys on this machine, for `agbox init` to offer as the agent's.

Finds the SSH agents running here (your usual one, and those of password
managers that serve SSH keys: 1Password, Bitwarden, Secretive), the public
keys they hold and the `.pub` files in ~/.ssh, and makes a new key for a
project: in 1Password through its `op` command, else a key file added to
your usual agent. Only public keys leave this module; private keys stay in
the agent, in 1Password or in ~/.ssh.

1Password's SSH agent serves only the vaults its agent.toml lists (with no
agent.toml, the Private/Personal one): agbox reads that file, never writes
it, to say which vaults it serves.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from .errors import AgboxError
from .onepassword import Vault
from .sshagent import identity_agent, parse_public

if sys.version_info >= (3, 11):
    import tomllib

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
# The vaults 1Password's SSH agent serves when no agent.toml lists others:
# the built-in one of each account, by its type where `op` reports it (a
# renamed one included; a shared vault named "Private" not), else by name.
ONEPASSWORD_DEFAULT_VAULTS = ("Private", "Personal", "Employee")
BUILT_IN_VAULT = "PERSONAL"
OTHER_VAULTS = ("EVERYONE", "USER_CREATED")
# 1Password may take a moment to serve a new item: asked this many times,
# this many seconds apart, for no longer than SERVE_WITHIN seconds in all
# (each listing may itself wait LIST_TIMEOUT).
# agent.toml, under a configuration folder.
AGENT_TOML = Path("1Password", "ssh", "agent.toml")
SERVE_TRIES = 6
SERVE_DELAY = 1.0
SERVE_WITHIN = 10.0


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


def create_in_onepassword(
    title: str, vault: str | None = None
) -> tuple[PublicKey, str]:
    """A new ed25519 key made inside 1Password, in `vault` (an ID; None: your
    default vault), and the name of the vault it went to ("" if 1Password
    didn't say); the private key never leaves 1Password."""
    try:
        result = subprocess.run(
            [
                "op",
                "item",
                "create",
                "--category=SSH Key",
                "--ssh-generate-key=ed25519",
                f"--title={title}",
                *([f"--vault={vault}"] if vault else []),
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
    return key, onepassword_vault_name(result.stdout)


def onepassword_public_key(output: str) -> PublicKey | None:
    """The public key in `op item create --format=json` output."""
    fields = _item(output).get("fields")
    for field in fields if isinstance(fields, list) else []:
        if isinstance(field, dict) and (
            field.get("id") == "public_key" or field.get("label") == "public key"
        ):
            keys = parse_lines(str(field.get("value", "")))
            if keys:
                return keys[0]
    return None


def onepassword_vault_name(output: str) -> str:
    """The name of the vault in `op item create --format=json` output."""
    vault = _item(output).get("vault")
    name = vault.get("name") if isinstance(vault, dict) else None
    return name if isinstance(name, str) else ""


def _item(output: str) -> dict[str, object]:
    try:
        item = json.loads(output)
    except ValueError:
        return {}
    return item if isinstance(item, dict) else {}


@dataclass(frozen=True)
class AgentToml:
    """What 1Password's agent.toml says about the vaults its SSH agent
    serves."""

    path: Path
    exists: bool
    # The vaults its [[ssh-keys]] entries serve whole, by name or ID as
    # written (an entry with `vault` and no `item`; an `account` beside it
    # names whose vault it is).
    vaults: tuple[str, ...] = ()
    partial: bool = False  # entries for one item, or an account alone
    problem: str = ""  # why it couldn't be read: nothing is known then

    def serves(self, vault: Vault) -> bool | None:
        """Whether the agent serves every key in `vault`; None: unknown."""
        if self.problem:
            return None
        if not self.exists:
            return is_built_in(vault)
        return vault.name in self.vaults or vault.id in self.vaults


def is_built_in(vault: Vault) -> bool:
    """Whether `vault` is an account's built-in Private/Personal/Employee
    one, which 1Password's SSH agent serves when there is no agent.toml."""
    kind = vault.type.upper()
    if kind == BUILT_IN_VAULT:
        return True
    if kind in OTHER_VAULTS:
        return False
    return vault.name in ONEPASSWORD_DEFAULT_VAULTS


def agent_toml_path() -> Path:
    """Where 1Password reads agent.toml: under $XDG_CONFIG_HOME when it is
    set, else under ~/.config."""
    xdg = os.environ.get("XDG_CONFIG_HOME")
    return (Path(xdg) if xdg else Path.home() / ".config") / AGENT_TOML


def agent_toml() -> AgentToml:
    """1Password's agent.toml, read (never written). With $XDG_CONFIG_HOME
    set, ~/.config's is looked at too: the 1Password app may not see the
    variable your shell sets (a macOS app doesn't, unless set for it), so
    when the two places disagree, which one it reads isn't known."""
    path = agent_toml_path()
    text = _read_toml(path)
    other = Path.home() / ".config" / AGENT_TOML
    if other != path and not isinstance(text, OSError):
        other_text = _read_toml(other)
        if other_text is not None and other_text != text:
            return AgentToml(
                path,
                exists=text is not None,
                problem=(
                    f"and {other} differ"
                    if text is not None
                    else f"isn't there, but {other} is"
                )
                + "; which one 1Password reads depends on whether its app sees "
                "XDG_CONFIG_HOME",
            )
    if text is None:
        return AgentToml(path, exists=False)
    if isinstance(text, OSError):
        return AgentToml(path, exists=True, problem=f"could not be read ({text})")
    return parse_agent_toml(path, text)


def _read_toml(path: Path) -> str | OSError | None:
    """The file's text; None when there is none."""
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except UnicodeDecodeError as error:
        return OSError(str(error))
    except OSError as error:
        return error


def parse_agent_toml(path: Path, text: str) -> AgentToml:
    entries: object = None
    if sys.version_info >= (3, 11):
        try:
            entries = tomllib.loads(text).get("ssh-keys", [])
        except tomllib.TOMLDecodeError as error:
            return AgentToml(path, exists=True, problem=f"is not valid TOML ({error})")
    if entries is None:
        # tomllib is 3.11's; agbox adds no dependency for this check.
        return AgentToml(path, exists=True, problem="reading it needs Python 3.11")
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        return AgentToml(path, exists=True, problem="ssh-keys is not a list of tables")
    vaults = []
    partial = False
    for entry in entries:
        vault = entry.get("vault")
        if isinstance(vault, str) and "item" not in entry:
            vaults.append(vault)
        else:
            partial = True
    return AgentToml(path, exists=True, vaults=tuple(vaults), partial=partial)


def serves_key(
    agent: Agent, fingerprint: str, tries: int = SERVE_TRIES, delay: float = SERVE_DELAY
) -> bool | None:
    """Whether `agent` holds the key, asked a few times, since 1Password may
    take a moment to serve a new item. None: it listed no key at all (locked,
    or not answering), so it couldn't be told."""
    listed = False
    deadline = time.monotonic() + SERVE_WITHIN
    for attempt in range(tries):
        if attempt:
            if time.monotonic() + delay > deadline:
                break
            time.sleep(delay)
        keys = agent_keys(agent)
        if any(key.fingerprint == fingerprint for key in keys):
            return True
        listed = listed or bool(keys)
    return False if listed else None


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
