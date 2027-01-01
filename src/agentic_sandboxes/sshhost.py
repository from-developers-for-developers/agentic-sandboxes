# SPDX-License-Identifier: GPL-3.0-or-later
"""Sandboxes as SSH hosts, for apps that work over SSH (the Claude desktop
app's SSH environments), on this machine.

`agbox enable ssh` names the folder's sandbox (`agbox-<folder>`) in a
registry under agbox's config, and writes a block for every name it holds:

    Host agbox-my-app
      ProxyCommand /path/to/python -I -c '…ssh-connect agbox-my-app…'

ssh starts that command for each connection and speaks SSH to it over a pipe:
no port is opened. It runs agbox's own code by its path, isolated (`-I`), so
nothing in the folder ssh happens to start from is imported, and with
Docker's folder first on PATH, which an app started from the Dock may lack.
agbox finds the folder by the name, starts its sandbox if none runs, and
passes the connection on (see cli/sshconnect.py).

Your ssh reads agbox's blocks through one `Include` line at the top of
~/.ssh/config, so their settings come before any `Host *` of yours (ssh takes
the first value it finds): no key or SSH agent of yours is offered, and no
forwarding is set up. Each block names one host exactly, so a host of yours
is never caught by agbox's.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import agentic_sandboxes

from .config import (
    INSTANCE_VARIABLE,
    SSH_APP_LOGIN,
    SSH_MODES,
    Config,
    app_name,
    config_home,
    docker_name,
    settings_file,
    settings_names,
    ssh_hosts,
    ssh_hosts_file,
)
from .errors import AgboxError

NAME = re.compile(r"agbox-[a-z0-9]+(-[a-z0-9]+)*")


def prefix() -> str:
    """How this agbox's host names start: `agbox-`, or `agbox-dev-` for a
    second install, so the two never name one host."""
    return f"{app_name()}-"


def include_note() -> str:
    return (
        f"# {app_name()}: SSH apps reach agbox sandboxes through this "
        "(`agbox disable ssh`)"
    )


# Not allowed in a path written into ssh's config, where it is quoted, on one
# line (a `%` is written as `%%`)...
_UNSAFE_IN_CONFIG = ('"', "'", "\\", "\n", "\r")
# ...nor, in the included file's, what ssh expands in `Include`.
_UNSAFE_IN_INCLUDE = (*_UNSAFE_IN_CONFIG, "*", "?", "[", "%", "${")
# Carried from where `agbox enable ssh` runs into every connection: an app
# started from the Dock has no shell profile, so they may differ there.
CARRIED = (
    INSTANCE_VARIABLE,
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
)


def folder() -> Path:
    return config_home() / "ssh"


def client_key() -> Path:
    """The key your ssh logs in with to a sandbox's own sshd (`app-login`;
    the gateway needs none)."""
    return folder() / "client_ed25519"


def client_public_key() -> str:
    path = client_key().with_suffix(".pub")
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        raise AgboxError(
            f"{path} is missing: run `agbox enable ssh --app-login` again"
        ) from None


def gateway_host_key() -> Path:
    """The gateway's host key (`--gateway`), made at `agbox enable ssh`."""
    return folder() / "gateway_host_ed25519"


def client_config() -> Path:
    return folder() / "config"


def user_config() -> Path:
    return Path.home() / ".ssh" / "config"


@contextlib.contextmanager
def _locked() -> Iterator[None]:
    """One change to the registry and your ssh config at a time."""
    folder().mkdir(mode=0o700, parents=True, exist_ok=True)
    with (folder() / ".lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def name_of(config: Config) -> str | None:
    for name, entry in ssh_hosts().items():
        if entry["root"] == str(config.root):
            return name
    return None


def lookup(name: str) -> tuple[Path, str]:
    """The folder and mode of an enabled host name."""
    if not NAME.fullmatch(name):
        raise AgboxError(f"{name!r} is not a host name of agbox's")
    entry = ssh_hosts().get(name)
    if entry is None:
        raise AgboxError(
            f"no folder is enabled as {name}: run `agbox enable ssh` in the folder"
        )
    root = Path(entry["root"])
    if settings_file(root) is None:
        raise AgboxError(
            f"{name} was {root}, which has no {settings_names(root)[0]} now (moved or "
            "removed?): run `agbox disable ssh` in any folder to forget it, "
            "and `agbox enable ssh` where it is now"
        )
    return root, str(entry["mode"])


def _new_name(config: Config, taken: set[str]) -> str:
    base = prefix() + docker_name(config.root.name)
    if base not in taken:
        return base
    # Another folder of the same name: the short hash agbox names it by.
    return base + "-" + config.folder_id.rsplit("-", 1)[-1]


def enable(config: Config, mode: str, asked: bool = True) -> str:
    """Register the folder under its host name and set up your ssh; returns
    the name. `asked`: you chose the mode (see sshconnect.py). What can be
    checked is checked before anything is written; the `Include` goes in only
    once agbox's file reads as ssh config."""
    assert mode in SSH_MODES
    if config.is_global:
        raise AgboxError(
            "this folder uses your global settings; give it its own first "
            "(`agbox init`), then enable ssh"
        )
    docker = _docker_folder()
    carried = _carried()
    _check_path(client_config(), _UNSAFE_IN_INCLUDE)
    for path in (client_key(), Path(sys.executable)):
        _check_path(path)
    _check_path(Path(_package_parent()))
    if docker:
        _check_path(Path(docker))
    _read(user_config())  # readable as text, or say so now
    with _locked():
        if mode == SSH_APP_LOGIN:
            _ensure_key(client_key(), "agbox")
        else:
            _ensure_key(gateway_host_key(), "agbox-gateway")
        hosts = ssh_hosts(strict=True)
        name = name_of(config) or _new_name(config, set(hosts))
        hosts[name] = {
            "root": str(config.root),
            "mode": mode,
            "docker": docker,
            "env": carried,
            "asked": asked,
        }
        _write_client_config(hosts, check=name)
        _ensure_include()
        _save(hosts)
    return name


def disable(config: Config) -> tuple[str | None, list[str]]:
    """Unregister the folder, and every name whose folder is gone; once none
    is left, take agbox's blocks and the `Include` out of your ssh. Returns
    the folder's name (or None) and the gone ones' names."""
    with _locked():
        hosts = ssh_hosts(strict=True)
        name = name_of(config)
        gone = [n for n, e in hosts.items() if _gone(Path(e["root"]))]
        for n in {*gone, *([name] if name else [])}:
            del hosts[n]
        if hosts:
            _write_client_config(hosts)
        else:
            _remove_include()
            client_config().unlink(missing_ok=True)
        _save(hosts)
    return name, [n for n in gone if n != name]


# Where removable and network drives are mounted: a folder there, or the
# drive itself, may only be unmounted now.
_MOUNTS = (Path("/Volumes"), Path("/media"), Path("/mnt"), Path("/run/media"))


def _gone(root: Path) -> bool:
    """Moved or deleted, or no longer an agbox folder; not a folder on a
    drive that is only unmounted now."""
    if settings_file(root) is not None:
        return False
    if root.exists():
        return True  # there, but no agbox folder now
    if any(
        m in root.parents and not (m / root.relative_to(m).parts[0]).exists()
        for m in _MOUNTS
    ):
        return False  # its drive isn't mounted
    return root.parent.is_dir()


def _carried() -> dict[str, str]:
    carried = {k: os.environ[k] for k in CARRIED if os.environ.get(k)}
    host = carried.get("DOCKER_HOST", "")
    if re.search(r"://[^/@]*:[^/@]*@", host):
        raise AgboxError(
            "DOCKER_HOST holds a password, which agbox would have to write into "
            "its ssh settings; use a Docker context instead (`docker context`)"
        )
    for value in carried.values():
        _check_path(Path(value))
    return carried


def _save(hosts: dict[str, dict[str, Any]]) -> None:
    _write_private(ssh_hosts_file(), json.dumps(hosts, indent=2, sort_keys=True) + "\n")


def _docker_folder() -> str:
    """Docker's folder, put first on PATH for the ProxyCommand ("" when it
    isn't installed now: the connection then says so)."""
    found = shutil.which("docker")
    return str(Path(found).parent) if found else ""


def _check_path(path: Path, unsafe: tuple[str, ...] = _UNSAFE_IN_CONFIG) -> None:
    found = [c for c in unsafe if c in str(path)]
    if found:
        raise AgboxError(
            f"{str(path)!r}: a path with {' or '.join(map(repr, found))} can't go "
            "in ssh's config, where agbox needs it for SSH apps"
        )


def _check_with_ssh(path: Path, name: str) -> None:
    """Have ssh read agbox's file before it replaces the one your config
    includes: a file it can't read would stop every ssh of yours."""
    if not shutil.which("ssh"):
        return
    result = subprocess.run(
        ["ssh", "-G", "-F", str(path), name],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise AgboxError(
            f"ssh can't read the settings agbox would write to {client_config()} "
            f"({result.stderr.strip()}); nothing was changed"
        )


def _ensure_key(key: Path, comment: str) -> None:
    if key.is_file() and key.with_suffix(".pub").is_file():
        return
    if not shutil.which("ssh-keygen"):
        raise AgboxError("ssh-keygen is not installed: install OpenSSH's client")
    key.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key.unlink(missing_ok=True)
    key.with_suffix(".pub").unlink(missing_ok=True)
    result = subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(key)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise AgboxError(f"ssh-keygen could not make {key}: {result.stderr.strip()}")


def _package_parent() -> str:
    return str(Path(agentic_sandboxes.__file__).resolve().parent.parent)


def proxy_command(name: str, docker: str, carried: dict[str, str]) -> str:
    """How ssh starts this agbox for `name`: this Python, isolated (no
    folder, no PYTHON* variables), finding agbox's own package, with
    Docker's folder first on PATH and `carried` (the CARRIED variables at
    its `agbox enable ssh`) set."""
    assert NAME.fullmatch(name)
    parent = _package_parent()
    path = (
        f"os.environ['PATH'] = {docker!r} + os.pathsep + os.environ.get('PATH', ''); "
        if docker
        else ""
    )
    code = (
        "import os, sys; "
        # Last, so nothing there stands in for the standard library; it is
        # there already when agbox is installed.
        f"{parent!r} in sys.path or sys.path.append({parent!r}); "
        f"os.environ.update({dict(sorted(carried.items()))!r}); "
        f"{path}"
        "from agentic_sandboxes.cli.main import main; "
        f"sys.exit(main(['ssh-connect', {name!r}]))"
    )
    words = [sys.executable, "-I", "-c", code]
    # ssh expands %-sequences in ProxyCommand: a path's own % stays one.
    return " ".join(shlex.quote(w).replace("%", "%%") for w in words)


def client_config_text(hosts: dict[str, dict[str, Any]]) -> str:
    key = str(client_key()).replace("%", "%%")
    lines = [
        "# Written by agbox (`agbox enable ssh`); rewritten each time: don't edit."
    ]
    for name in sorted(hosts):
        lines += [
            "",
            f"Host {name}",
            "  ProxyCommand "
            + proxy_command(name, hosts[name]["docker"], hosts[name]["env"]),
            # The connection is a pipe ssh starts itself, never a network:
            # nobody can stand in the middle, so there is no host key to pin.
            "  StrictHostKeyChecking no",
            "  UserKnownHostsFile /dev/null",
            "  LogLevel ERROR",
            "  User agent",
            # Your own `Host *` can't add a command or a terminal to the app's.
            "  RemoteCommand none",
            "  RequestTTY auto",
            "  ProxyJump none",
        ]
        if hosts[name]["mode"] == SSH_APP_LOGIN:
            lines += [f'  IdentityFile "{key}"', "  IdentitiesOnly yes"]
        else:
            lines += ["  IdentityFile none", "  IdentitiesOnly yes"]
        lines += [
            "  IdentityAgent none",
            "  PasswordAuthentication no",
            "  KbdInteractiveAuthentication no",
            "  ForwardAgent no",
            "  ForwardX11 no",
            "  ClearAllForwardings yes",
            "  ControlMaster no",
            "  ControlPath none",
        ]
    return "\n".join(lines) + "\n"


def _write_client_config(
    hosts: dict[str, dict[str, Any]], check: str | None = None
) -> None:
    """Write agbox's file; with `check`, only once ssh read it as written."""
    text = client_config_text(hosts)
    if check is not None:
        folder().mkdir(mode=0o700, parents=True, exist_ok=True)
        trial = folder() / ".config.trial"
        _write_private(trial, text)
        try:
            _check_with_ssh(trial, check)
        finally:
            trial.unlink(missing_ok=True)
    _write_private(client_config(), text)


def _include_line() -> str:
    return f'Include "{client_config()}"'


def _ensure_include() -> None:
    path = user_config()
    text = _read(path)
    line = _include_line()
    if line in (existing.rstrip("\r\n") for existing in text.splitlines(True)):
        return
    _write_through(path, f"{include_note()}\n{line}\n\n{text}")


def _remove_include() -> None:
    """Take out the lines agbox added, and nothing else: your line endings
    and blank lines stay as they are."""
    path = user_config()
    text = _read(path)
    if not text:
        return
    lines = text.splitlines(True)
    ours = (include_note(), _include_line())
    kept: list[str] = []
    skip_blank = False
    for line in lines:
        bare = line.rstrip("\r\n")
        if bare in ours:
            skip_blank = True
            continue
        if skip_blank and not bare:
            skip_blank = False
            continue
        skip_blank = False
        kept.append(line)
    _write_through(path, "".join(kept))


def _read(path: Path) -> str:
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return ""
    except OSError as error:
        raise AgboxError(f"{path} can't be read ({error.strerror})") from None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise AgboxError(f"{path} is not UTF-8 text; agbox leaves it alone") from None


def _write_through(path: Path, text: str) -> None:
    """Replace the file's text, keeping it where it is: a link to your
    dotfiles stays a link, and its target gets the text."""
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as error:
        raise AgboxError(f"{path.parent} can't be made ({error.strerror})") from None
    target = path.resolve()
    mode = target.stat().st_mode & 0o777 if target.exists() else 0o600
    _replace(target, text, mode)


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise AgboxError(f"{path} is a symbolic link; remove it and try again")
    _replace(path, text, 0o600)


def _replace(path: Path, text: str, mode: int) -> None:
    try:
        _replace_or_fail(path, text, mode)
    except OSError as error:
        raise AgboxError(f"{path} can't be written ({error.strerror})") from None


def _replace_or_fail(path: Path, text: str, mode: int) -> None:
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        Path(temporary).replace(path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
