# SPDX-License-Identifier: GPL-3.0-or-later
"""The outbound list: which domains a strict sandbox may connect to.

It is kept on this machine, outside the folder, and changed only with
`agbox allow` / `agbox deny`: neither the agent nor a commit can widen it.
Changes apply at once: the effective list is a file in a folder mounted
read-only into running sandboxes, and their proxy re-reads it.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
import re
import tempfile
from collections.abc import Iterable, Iterator
from pathlib import Path

from .agents import AGENTS
from .config import Config, ConfigError, config_home

# Shipped defaults; each covers its subdomains.
DEFAULTS = (
    # The agent (API, login)
    "anthropic.com",
    "claude.ai",
    "claude.com",
    # Git hosts
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    # GitHub downloads (Composer zips)
    "githubusercontent.com",
    # PHP packages
    "packagist.org",
    # JS packages
    "npmjs.org",
    "yarnpkg.com",
    # Python packages
    "pypi.org",
    "pythonhosted.org",
)
# Shipped refusals: where packages are published, not fetched from. An agent
# handed someone's token could otherwise publish what it read. `agbox allow`
# lifts one.
DEFAULT_DENIED = (
    "upload.pypi.org",
    "test.pypi.org",
    "uploads.github.com",
)
MOUNT_TARGET = "/run/agbox/outbound"
# The ports the proxy allows without one in the list (sandbox_proxy.USUAL_PORTS).
USUAL_PORTS = ("80", "443", "22")
MAX_PORT = 65535
DOMAIN = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9][a-z0-9-]*[a-z0-9]|[a-z0-9-]+"
)


def _key(config: Config) -> str:
    return hashlib.sha256(str(config.root).encode()).hexdigest()[:16]


def _list_file(config: Config, global_: bool) -> Path:
    return config_home() / "domains" / ("global" if global_ else _key(config))


def published_dir(config: Config) -> Path:
    """The folder mounted read-only into the sandbox, holding the effective list."""
    return config_home() / "outbound" / _key(config)


def normalize(text: str) -> str:
    """A domain from what people paste.

    `https://API.Example.com:443/x` -> `api.example.com`,
    `*.example.com` -> `example.com`, `example.com:8443` stays (a port the
    proxy does not allow by itself)."""
    value = text.strip().lower()
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value)
    value = value.split("/", 1)[0].split("@")[-1]
    port = ""
    if value.startswith("["):
        value = value[1:].split("]", 1)[0]
    elif value.count(":") == 1:
        value, port = value.split(":", 1)
    value = value.removeprefix("*.").strip(".")
    if not DOMAIN.fullmatch(value) and not _is_ip(value):
        raise ConfigError(f"`{text}` is not a domain")
    if port and not (port.isdigit() and 0 < int(port) <= MAX_PORT):
        raise ConfigError(f"`{text}`: `{port}` is not a port")
    if port and port.lstrip("0") not in USUAL_PORTS and not _is_ip(value):
        return f"{value}:{int(port)}"
    return value


def _is_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _read(path: Path) -> dict[str, bool]:
    """domain -> True (allowed) / False (denied)."""
    rules: dict[str, bool] = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                rules[line.lstrip("-")] = not line.startswith("-")
    return rules


def _write(path: Path, rules: dict[str, bool]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(
        ("" if allowed else "-") + domain + "\n"
        for domain, allowed in sorted(rules.items())
    )
    _replace(path, text)


def _replace(path: Path, text: str) -> None:
    # Written next to the target and renamed over it, so the proxy never reads
    # half a file; a temporary name of its own, so two agbox runs never share
    # one.
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.chmod(name, 0o644)  # noqa: PTH101
        Path(name).replace(path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


@contextlib.contextmanager
def _locked(path: Path) -> Iterator[None]:
    """One change to `path` at a time: two `agbox allow` runs at once must not
    each drop the other's domain."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_name(f".{path.name}.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def change(
    config: Config, domains: Iterable[str], allow: bool, global_: bool
) -> list[str]:
    names = [normalize(d) for d in domains]
    path = _list_file(config, global_)
    with _locked(path):
        rules = _read(path)
        for name in names:
            rules[name] = allow
        _write(path, rules)
        publish(config)
    return names


def effective(config: Config) -> tuple[dict[str, str], dict[str, str]]:
    """(allowed, denied), each domain -> where it comes from."""
    allowed = {d: "default" for d in DEFAULTS}
    for agent in (AGENTS[name] for name in config.agents):
        allowed.update({domain: f"for {agent.title}" for domain in agent.domains})
    denied = {d: "default" for d in DEFAULT_DENIED}
    for global_, source in ((True, "global"), (False, "this folder")):
        for domain, allow in _read(_list_file(config, global_)).items():
            if allow:
                allowed[domain] = source
                denied.pop(domain, None)
            else:
                allowed.pop(domain, None)
                denied[domain] = source
    return allowed, denied


def reaches(config: Config, host: str, port: int = 443) -> bool:
    """Whether a strict sandbox's proxy connects to `host` on that port, as
    sandbox_proxy.Rules.address decides it: a refusal anywhere wins."""

    def covers(entry: str) -> bool:
        domain, _, listed = entry.partition(":")
        ports = ("", "443") if port == 443 else (str(port),)  # noqa: PLR2004
        return listed in ports and (host == domain or host.endswith("." + domain))

    allowed, denied = effective(config)
    return not any(map(covers, denied)) and any(map(covers, allowed))


def limit_warnings(config: Config) -> list[str]:
    """Listed domains above a host of security.limits: the site's other names
    there are reached with any method."""
    allowed, _ = effective(config)
    domains = {entry.partition(":")[0] for entry in allowed} - set(config.limited)
    found: dict[str, list[str]] = {}
    for host in config.limited:
        for domain in domains:
            if host.endswith("." + domain):
                found.setdefault(domain, []).append(host)
    return [
        f"security.limits holds {', '.join(hosts)} alone: {domain} is on the "
        "outbound list, and its other subdomains are reached with any method; "
        "limit those the site uses too, or allow only the names you need"
        for domain, hosts in sorted(found.items())
    ]


def publish(config: Config) -> Path:
    """Write the effective list where the sandbox reads it; returns the folder."""
    allowed, denied = effective(config)
    folder = published_dir(config)
    folder.mkdir(parents=True, exist_ok=True)
    text = "# Written by agbox; change it with `agbox allow` / `agbox deny`.\n"
    text += "".join(f"{d}\n" for d in sorted(allowed)) + "".join(
        f"-{d}\n" for d in sorted(denied)
    )
    target = folder / "domains"
    if not target.is_file() or target.read_text(encoding="utf-8") != text:
        _replace(target, text)
    return folder
