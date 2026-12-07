# SPDX-License-Identifier: GPL-3.0-or-later
"""What `agbox init` can tell about a folder before asking: the agents used
in it, its compose stack, and files that look like secrets.

Only reads files; no docker calls.
"""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .agents import AGENTS
from .hidden import skipped

COMPOSE_FILES = (
    "compose.yaml",
    "compose.yml",
    "docker-compose.yml",
    "docker-compose.yaml",
)

# Agents agbox does not support yet, recognized so init can say so.
OTHER_AGENTS = {
    "Codex": [".codex", "AGENTS.md"],
    "Gemini CLI": [".gemini", "GEMINI.md"],
    "Cursor": [".cursor"],
}

# Services worth reaching by default: where the app keeps its data.
DATA_IMAGES = re.compile(
    r"(^|/)(mysql|mariadb|postgres|postgis|redis|valkey|memcached|mongo|meilisearch|typesense)([:@-]|$)"
)


# ---- agents


def agents(root: Path) -> dict[str, list[str]]:
    """Supported agent name -> markers found in the folder (possibly none)."""
    return {
        name: [m for m in agent.markers if (root / m).exists()]
        for name, agent in AGENTS.items()
    }


def other_agents(root: Path) -> dict[str, list[str]]:
    found = {
        title: [m for m in markers if (root / m).exists()]
        for title, markers in OTHER_AGENTS.items()
    }
    return {title: markers for title, markers in found.items() if markers}


# ---- compose


@dataclass
class Service:
    name: str
    image: str | None
    built: bool
    sees_folder: bool  # bind-mounts this whole folder

    @property
    def is_data(self) -> bool:
        return bool(self.image and DATA_IMAGES.search(self.image.lower()))

    def describe(self) -> str:
        what = self.image or ""
        if self.built:
            what = f"{what} (built here)" if what else "built here"
        return what


@dataclass
class Compose:
    path: Path
    services: list[Service] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)

    def app(self) -> Service | None:
        """The service most likely running this folder's code."""
        for wanted in (
            lambda s: s.built and s.sees_folder,
            lambda s: s.sees_folder,
            lambda s: s.built,
        ):
            for service in self.services:
                if wanted(service):
                    return service
        return None


def compose(root: Path) -> Compose | None:
    for name in COMPOSE_FILES:
        path = root / name
        if path.is_file():
            break
    else:
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return Compose(path)
    if not isinstance(data, dict):
        return Compose(path)
    result = Compose(
        path,
        networks=[n for n in (data.get("networks") or {}) if isinstance(n, str)]
        or ["default"],
    )
    for name, spec in (data.get("services") or {}).items():
        if not isinstance(spec, dict):
            continue
        image = spec.get("image") if isinstance(spec.get("image"), str) else None
        result.services.append(
            Service(
                name, image, "build" in spec, _sees_folder(spec.get("volumes"), root)
            )
        )
    return result


def _sees_folder(volumes: Any, root: Path) -> bool:
    for volume in volumes or []:
        if isinstance(volume, str):
            source = volume.split(":", 1)[0] if ":" in volume else ""
        elif isinstance(volume, dict) and volume.get("type", "bind") == "bind":
            source = str(volume.get("source") or "")
        else:
            continue
        # The whole folder; partial mounts are checked precisely at start.
        if source.rstrip("/") in (".", "${PWD}", "$PWD", str(root)):
            return True
    return False


# ---- secrets


@dataclass
class Secret:
    pattern: str  # what goes into `hidden`
    reason: str
    found: list[str]  # paths relative to the folder
    checked: bool = True


KEY_PATTERNS = (
    "*.key",
    "*.pem",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
)
NAMED = (
    "credentials.json",
    "credentials.yml",
    "credentials.yaml",
    "auth.json",
    "secrets.json",
    "secrets.yml",
    "secrets.yaml",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "*.secret",
)
SECRET_DIRS = ("secrets", ".secrets")
# .env files that are templates or test settings, not secrets as a rule.
ENV_TEMPLATES = re.compile(
    r"\.env\.(example|sample|dist|template|defaults|testing|test|ci)$"
)
CONTENT = re.compile(rb'"(private_key|client_secret|refresh_token)"\s*:')


def secrets(root: Path, limit: int = 100_000) -> list[Secret]:
    """Secret-looking files, as `hidden` patterns. The defaults come first."""
    env_found: list[str] = []
    # By file name: a name covers every copy (worktrees, a new one too).
    env_other: dict[str, list[str]] = {}
    named: dict[str, list[str]] = {}
    content: dict[str, list[str]] = {}
    structured: dict[str, int] = {}  # how many JSON/YAML files have each name
    dirs: list[str] = []
    keys: dict[str, list[str]] = {}
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root):
        if seen > limit:  # the whole walk stops, not just this folder
            break
        base = Path(dirpath)
        rel_base = base.relative_to(root)
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if not skipped(base / d) and not d.startswith(".git")
        ]
        for d in list(dirnames):
            if d in SECRET_DIRS:
                dirs.append((rel_base / d).as_posix())
                dirnames.remove(d)
        for name in sorted(filenames):
            seen += 1
            if seen > limit:
                break
            rel = (rel_base / name).as_posix()
            if name == ".env":
                env_found.append(rel)
            elif name.startswith(".env.") and not ENV_TEMPLATES.search(name):
                env_other.setdefault(name, []).append(rel)
            elif name.endswith(".pub"):
                continue
            elif any(fnmatch.fnmatchcase(name, p) for p in KEY_PATTERNS):
                pattern = next(p for p in KEY_PATTERNS if fnmatch.fnmatchcase(name, p))
                keys.setdefault(pattern, []).append(rel)
            elif any(fnmatch.fnmatchcase(name, p) for p in NAMED):
                named.setdefault(name, []).append(rel)
            elif name.endswith((".json", ".yml", ".yaml")):
                structured[name] = structured.get(name, 0) + 1
                if _has_secret_fields(base / name):
                    content.setdefault(name, []).append(rel)

    result = [Secret(".env", "environment settings", env_found)]
    for name, found in env_other.items():
        result.append(Secret(name, "environment settings", found))
    for pattern in ("*.key", "id_rsa", "id_ed25519"):
        result.append(Secret(pattern, "private keys", keys.pop(pattern, [])))
    for pattern, found in keys.items():
        result.append(Secret(pattern, "keys and certificates", found))
    for name, found in named.items():
        result.append(Secret(name, "credentials", found))
    for name, found in content.items():
        reason = "contains a private key or secret"
        # Copies of one file (e.g. in each worktree), and no file of that name
        # without a secret: the name covers them all. Else each path, so a
        # common name (settings.json) doesn't hide unrelated files.
        if len(found) > 1 and structured[name] == len(found):
            result.append(Secret(name, reason, found))
        else:
            result.extend(Secret(_anchored(rel), reason, [rel]) for rel in found)
    result.append(
        Secret(
            "secrets/",
            "secret folders",
            [d for d in dirs if d.endswith("secrets") and not d.endswith(".secrets")],
        )
    )
    for d in dirs:
        if d.endswith(".secrets"):
            result.append(Secret(_anchored(d) + "/", "secret folders", [d]))
    return result


def _anchored(rel: str) -> str:
    """A pattern for exactly this path: with a "/" it matches from the folder."""
    return rel if "/" in rel else "/" + rel


def _has_secret_fields(path: Path) -> bool:
    try:
        if path.stat().st_size > 256 * 1024:
            return False
        return bool(CONTENT.search(path.read_bytes()))
    except OSError:
        return False
