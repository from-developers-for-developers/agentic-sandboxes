# SPDX-License-Identifier: GPL-3.0-or-later
"""agbox.yaml: only what is needed to bootstrap the sandbox.

Anything else is plain Docker Compose and belongs in agbox.local.yaml.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .agents import AGENTS
from .errors import ConfigError

CONFIG_NAME = "agbox.yaml"
OVERRIDE_NAME = "agbox.local.yaml"

KEYS = (
    "agents",
    "default_agent",
    "image",
    "network",
    "services",
    "host_access",
    "outbound",
    "ssh_key",
    "ssh_agent",
    "ssh_agent_socket",
    "git_repos",
    "git_identity",
    "hidden",
    "replace",
    "host_values",
    "agent_settings",
    "agent_login",
    "install",
    "self_analysis",
)

# Where the agent's login is kept (`agent_login`).
LOGIN_SANDBOX = "sandbox"
LOGIN_HOST = "host"

TEMPLATE = """\
# agbox: what the agent's sandbox gets. Only this folder is mounted into it.
# Anything else is plain Docker Compose: put it in agbox.local.yaml, your
# personal additions, kept out of git (relative paths there resolve from this
# folder), such as a higher mem_limit or pids_limit. Settings there that take
# a protection away (privileged, cap_add, the Docker socket, …) are named
# when you approve it.

# ---- The agent

# The coding agents this folder may run (supported: claude). default_agent
# starts with `agbox` alone; any of them with `agbox agent NAME`.
agents: {agents}
default_agent: {default_agent}

# Where the agent's login is kept:
#   sandbox: in the sandbox, as the agent stores it once you sign in there.
#     The agent can read it, and so could send it anywhere it may connect.
#   host: on this machine only (the macOS Keychain, or ~/.config/agbox). The
#     agent gets a placeholder and agbox adds the real token to its API
#     calls, so it can use the login while it runs but never take it. Store
#     the token with `agbox token set` (for Claude: from `claude setup-token`).
agent_login: {agent_login}

# Settings each agent must run with, in the agent's own format (for Claude,
# the keys of Claude Code's settings.json). They win over the folder's own
# (.claude/settings.json), the agent can't change them, and a change applies
# at the next start without a rebuild. Most command-line flags have a
# setting: `model: opus` for --model opus, `permissions: defaultMode:` for
# --permission-mode. Claude's built-in sandboxing is turned off (agbox is the
# sandbox); permission prompts stay on unless you change them. E.g.:
#   agent_settings:
#     claude:
#       model: opus
#       permissions:
#         deny: ["Bash(git push:*)"]   # never push
#         defaultMode: acceptEdits     # edit files without asking first
agent_settings: {{}}

# On the sandbox's first start, and after a change to these settings, the
# agent begins by checking the sandbox has what this project needs (tools,
# versions, domains, services) and tells you what to add here, and why.
# Run it yourself any time with /agbox-self-analysis.
self_analysis: true

# ---- What the sandbox is built from

# Base image. Empty: a small Debian image with the agent's CLI. Or one of:
#   image: python:3.12-slim          an image by name (Debian/Ubuntu or Alpine based)
#   image: ./docker/dev/Dockerfile   your own Dockerfile
#   image: service:app               whatever a service in your compose file uses
# A Dockerfile or service built here is shown and approved first, like these
# settings, and built without the hidden files.
image:{image}

# Shell commands run as root while building the image, after the agent's CLI.
# The image is rebuilt by itself when these, `image` or the base image change.
install: []

# Values read on this machine at every start, usable in `install` as $NAME.
# The commands run in ~/.config/agbox, not in this folder: don't make them
# read or run files from here, which the agent can change. When one changes,
# the sandbox image is rebuilt, e.g. to keep a tool in step:
#   host_values:
#     NODE_VERSION: node --version
host_values: {{}}

# ---- What it may reach

# Reach only these services of this folder's compose stack, by name (e.g.
# mysql), over a private network; the stack's other containers stay out of
# reach. Every container listed becomes part of what the agent can use: it
# should not mount or hold anything hidden from the agent.
services: {services}

# Or join a whole Docker network (all its containers), as `docker network ls`
# shows it or as your compose file names it.
network:{network}

# Let the sandbox reach this machine (host.docker.internal, published ports)
# and the local network. Off: only the internet and the networks above.
host_access: false

# Where the sandbox may connect on the internet:
#   strict: only to the domains on your outbound list. It ships with Claude, the
#     git hosts and the package registries, and is kept on this machine, outside
#     this folder, so neither the agent nor a commit can widen it. Change it
#     with `agbox allow DOMAIN` / `agbox deny DOMAIN` (applies at once), see it
#     with `agbox domains`, and see what was refused with `agbox blocked`.
#     Domains are reachable on ports 443, 80 and 22; `agbox allow DOMAIN:PORT`
#     adds another. Upload hosts (upload.pypi.org, …) are refused by default.
#   open: the whole internet.
# The services and networks above are reachable either way; building the
# image (install) always has the whole internet.
outbound: {outbound}

# ---- Git and SSH

# The name and email on the agent's commits. Empty: yours, read from git on
# this machine at every start. E.g.:
#   git_identity:
#     name: Claude (sandbox)
#     email: you@example.com
git_identity:{git_identity}

# Private key for git over SSH inside the sandbox. Use one that can reach only
# the repositories the agent may push to, never your personal key, and keep
# it outside this folder (the agent can read anything in it that isn't hidden).
ssh_key:

# Or keys from your SSH agent (1Password, ssh-agent, …), instead of ssh_key:
# the private key never enters the sandbox, and your SSH agent handles each
# use as it does on this machine (asking you first, if it is set up to). List
# the public keys the sandbox may use (a .pub file outside this folder, an
# `ssh-ed25519 AAAA…` line, or a SHA256: fingerprint); ssh in the sandbox
# offers exactly these, in order, and your SSH agent's other keys stay out of
# reach. E.g.:
#   ssh_agent:
#     - ~/.ssh/github-deploy.pub
ssh_agent:{ssh_agent}
# Your SSH agent's socket. Empty: the IdentityAgent of your ssh
# configuration, else SSH_AUTH_SOCK. `SSH_AUTH_SOCK`: that variable's agent,
# even when your ssh configuration names another (its path may change at
# each login).
ssh_agent_socket:{ssh_agent_socket}

# Repositories git in the sandbox may fetch from and push to with a token
# that stays on this machine: agbox's proxy adds it to these repositories'
# requests only, so the agent can use it here but never take it, nor reach
# another repository with it. Their remotes keep their URLs (HTTPS, or SSH
# such as git@bitbucket.org:team/app.git): inside the sandbox git sends them
# through the proxy. Store a token per host with `agbox token set git HOST`,
# best one limited to these repositories (a Bitbucket repository access
# token, a GitHub fine-grained token). E.g.:
#   git_repos:
#     - https://bitbucket.org/team/app.git
git_repos:{git_repos}

# ---- Files

# Hidden from the agent: matching files look empty, matching folders look
# empty (in memory). A pattern without "/" matches at any depth, one with "/"
# matches from this folder; a trailing "/" matches folders only.
# Not searched: .git and installed code (node_modules, vendor, .tox, .nox,
# Python and conda environments); list one (".venv/") to hide it whole.
# On a case-insensitive disk (macOS) patterns ignore case, and a hidden file
# with a long name (e.g. .env.production) stops the start: put it in a hidden folder.
hidden:
{hidden}

# Shown to the agent in place of the real file or folder (read-only), e.g. a
# .env with local values only. Wins over `hidden` for the same path. A source
# in this folder must be a real file, not a link.
#   replace:
#     .env: .env.agbox
replace: {{}}
"""


@dataclass
class Config:
    root: Path
    agents: list[str]
    default_agent: str
    image: str | None = None
    network: str | None = None
    services: list[str] = field(default_factory=list)
    host_access: bool = False
    outbound: str = "strict"
    ssh_key: str | None = None
    ssh_agent: list[str] = field(default_factory=list)
    ssh_agent_socket: str | None = None
    git_repos: list[str] = field(default_factory=list)  # https://host/path.git
    git_identity: dict[str, str] = field(default_factory=dict)
    hidden: list[str] = field(default_factory=list)
    replace: dict[str, str] = field(default_factory=dict)
    host_values: dict[str, str] = field(default_factory=dict)
    agent_settings: dict[str, dict] = field(default_factory=dict)
    agent_login: str = LOGIN_SANDBOX
    install: list[str] = field(default_factory=list)
    self_analysis: bool = True
    # Where agbox.yaml lives when it is not in the folder: your global settings.
    settings: Path | None = None
    # The settings files exactly as they were read, by name (None: no such
    # file). Approval compares and stores these, never a second read, so what
    # runs is what was approved.
    texts: dict[str, str | None] = field(default_factory=dict, repr=False)

    @property
    def config_dir(self) -> Path:
        return self.settings or self.root

    @property
    def login_on_host(self) -> bool:
        """The agent's login stays on this machine (`agent_login`)."""
        return self.agent_login == LOGIN_HOST

    @property
    def is_global(self) -> bool:
        return self.settings is not None and self.settings != self.root

    @property
    def state_dir(self) -> Path:
        """Where agbox writes the files it generates for this folder: outside
        it, so the agent can neither change them nor turn them into links."""
        key = hashlib.sha256(str(self.root).encode()).hexdigest()[:16]
        return cache_dir() / "folders" / key

    @property
    def folder_id(self) -> str:
        """The folder's name for Docker: its base name and a short hash of its
        path, so ~/a/app and ~/b/app never share a project, image or network."""
        digest = hashlib.sha256(str(self.root).encode()).hexdigest()[:6]
        return f"{docker_name(self.root.name)}-{digest}"

    @property
    def image_prefix(self) -> str:
        """Global settings: one set of images for every folder that uses them."""
        return "global" if self.is_global else self.folder_id

    @property
    def override_file(self) -> Path:
        return self.config_dir / OVERRIDE_NAME


def slug(name: str) -> str:
    """Normalize a name the way Docker Compose does for project names: what
    the folder's own stack is called."""
    value = re.sub(r"[^a-z0-9_-]", "", name.lower())
    return value or "project"


def docker_name(name: str) -> str:
    """`name` as a part of an image, project, network or volume name agbox
    creates: lower case letters and digits joined by single dashes."""
    value = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return value or "project"


def too_broad(folder: Path) -> bool:
    """Whether sandboxing `folder` would hand over far more than a project:
    the root of a disk, your home, or a folder that holds your home."""
    folder = folder.resolve()
    home = Path.home().resolve()
    return folder == Path(folder.anchor) or folder == home or folder in home.parents


def refuse_broad(folder: Path) -> None:
    if too_broad(folder):
        raise ConfigError(
            f"not sandboxing {folder}: it holds too much (your keys, settings, every "
            "project). cd into a project or a working folder first"
        )


def config_home() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "agbox"


def cache_dir() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "agbox"


def global_dir() -> Path:
    """Where `agbox init --global` puts your default sandbox settings."""
    return config_home()


def find(start: Path) -> Config:
    """The settings for a sandbox of `start`: the folder's own agbox.yaml (here
    or in a parent), else your global one, with `start` as the folder."""
    start = start.resolve()
    root = _settings_folder(start)
    if root is not None:
        # The folder's own settings, errors and all: a typo in them must not
        # fall back to other settings.
        refuse_broad(root)
        return load(root)
    if not (global_dir() / CONFIG_NAME).is_file():
        raise ConfigError(
            f"no {CONFIG_NAME} here or in a parent folder, and no global settings; "
            "run `agbox init` (this folder) or `agbox init --global` (everywhere)"
        )
    refuse_broad(start)
    return load(start, settings=global_dir())


def find_root(start: Path) -> Path:
    root = _settings_folder(start.resolve())
    if root is None:
        raise ConfigError(
            f"no {CONFIG_NAME} here or in a parent folder; run `agbox init` first"
        )
    refuse_broad(root)
    return root


def has_settings(start: Path) -> bool:
    """Whether `find` has settings to use for `start`: its own or your global
    ones."""
    return (
        _settings_folder(start.resolve()) is not None
        or (global_dir() / CONFIG_NAME).is_file()
    )


def _settings_folder(start: Path) -> Path | None:
    for folder in (start, *start.parents):
        if (folder / CONFIG_NAME).is_file():
            return folder
    return None


def load(root: Path, settings: Path | None = None) -> Config:
    where = settings or root
    path = where / CONFIG_NAME
    if (where / "agbox.override.yaml").exists():
        raise ConfigError(
            f"agbox.override.yaml is now called {OVERRIDE_NAME}; rename it"
        )
    try:
        text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(text) or {}
        override = where / OVERRIDE_NAME
        override_text = (
            override.read_text(encoding="utf-8") if override.is_file() else None
        )
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise ConfigError(f"{path}: {error}") from None
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a mapping of settings")
    if "agent_credentials" in data:  # its name on dev, before a release
        raise ConfigError(
            f"{path}: `agent_credentials` is now `agent_login`: write "
            f"`agent_login: {LOGIN_HOST}` for `proxy`, `{LOGIN_SANDBOX}` for empty"
        )
    unknown = sorted(set(data) - set(KEYS))
    if unknown:
        raise ConfigError(f"{path}: unknown setting(s): {', '.join(unknown)}")

    agents = _str_list(data, "agents", path)
    default = _opt_str(data, "default_agent", path) or (agents[0] if agents else None)
    if not default:
        raise ConfigError(f"{path}: no agent configured; run `agbox init claude`")
    unknown_agents = [name for name in agents if name not in AGENTS]
    if unknown_agents:
        raise ConfigError(
            f"{path}: agents: unknown agent(s) {', '.join(unknown_agents)}; "
            f"available: {', '.join(AGENTS)}"
        )
    if default not in agents:
        raise ConfigError(
            f"{path}: default_agent: `{default}` is not in agents "
            f"({', '.join(agents) or 'none'})"
        )
    if settings is not None and settings != root:
        if data.get("services"):
            raise ConfigError(
                f"{path}: `services` is for a folder's own agbox.yaml, not the global "
                "one"
            )
        if str(data.get("image") or "").startswith("service:"):
            raise ConfigError(
                f"{path}: `image: service:…` is for a folder's own agbox.yaml, not "
                "the global one"
            )
    ssh_key = _opt_str(data, "ssh_key", path)
    ssh_agent = _str_list(data, "ssh_agent", path)
    if ssh_key and ssh_agent:
        raise ConfigError(
            f"{path}: set `ssh_key` or `ssh_agent`, not both: the sandbox uses "
            "either a key file or keys from your SSH agent"
        )
    if data.get("ssh_agent_socket") and not ssh_agent:
        raise ConfigError(
            f"{path}: `ssh_agent_socket` is set but `ssh_agent` lists no key"
        )
    return Config(
        settings=settings,
        root=root,
        agents=agents,
        default_agent=default,
        image=_opt_str(data, "image", path),
        network=_opt_str(data, "network", path),
        services=_str_list(data, "services", path),
        host_access=_bool(data, "host_access", path),
        outbound=_choice(data, "outbound", ("strict", "open"), path),
        ssh_key=ssh_key,
        ssh_agent=ssh_agent,
        ssh_agent_socket=_opt_str(data, "ssh_agent_socket", path),
        git_repos=_git_repos(data, path),
        git_identity=_git_identity(data, path),
        hidden=_str_list(data, "hidden", path),
        replace=_str_map(data, "replace", path),
        host_values=_host_values(data, path),
        agent_settings=_agent_settings(data, path),
        agent_login=_agent_login(data, agents, path),
        install=_str_list(data, "install", path),
        self_analysis=_bool(data, "self_analysis", path, default=True),
        texts={CONFIG_NAME: text, OVERRIDE_NAME: override_text},
    )


DEFAULT_HIDDEN = [".env", "*.key", "id_rsa", "id_ed25519", "secrets/"]


def render(
    agents: list[str],
    image: str | None = None,
    services: list[str] | None = None,
    network: str | None = None,
    hidden: list[str] | None = None,
    git_identity: dict[str, str] | None = None,
    outbound: str = "strict",
    ssh_agent: list[str] | None = None,
    ssh_agent_socket: str | None = None,
    git_repos: list[str] | None = None,
    agent_login: str = "sandbox",
) -> str:
    """agbox.yaml with these values and all the explaining comments."""
    hidden = DEFAULT_HIDDEN if hidden is None else hidden
    identity = "".join(
        f"\n  {k}: {_scalar(v)}" for k, v in (git_identity or {}).items() if v
    )
    return TEMPLATE.format(
        agents="[" + ", ".join(agents) + "]",
        default_agent=agents[0],
        image=f" {_scalar(image)}" if image else "",
        services="[" + ", ".join(_scalar(s) for s in services or []) + "]",
        network=f" {_scalar(network)}" if network else "",
        hidden="\n".join(f"  - {_scalar(p)}" for p in hidden) if hidden else "  []",
        git_identity=identity,
        outbound=outbound,
        ssh_agent=(
            "".join(f"\n  - {_scalar(k)}" for k in ssh_agent) if ssh_agent else " []"
        ),
        ssh_agent_socket=f" {_scalar(ssh_agent_socket)}" if ssh_agent_socket else "",
        git_repos=(
            "".join(f"\n  - {_scalar(r)}" for r in git_repos) if git_repos else " []"
        ),
        agent_login=agent_login,
    ).replace("hidden:\n  []", "hidden: []")


def _scalar(value: str) -> str:
    """A YAML scalar, quoted only when it has to be."""
    try:
        plain = yaml.safe_load(value) == value
    except yaml.YAMLError:
        plain = False
    return value if plain and value[:1] not in "*&!|>%@`" else json.dumps(value)


def create(root: Path, agents: str | Sequence[str], **values: Any) -> None:
    """Write agbox.yaml; agents is a name or a list (the first is the default)."""
    (root / CONFIG_NAME).write_text(
        render([agents] if isinstance(agents, str) else list(agents), **values),
        encoding="utf-8",
    )


def add_agent(root: Path, agent: str) -> bool:
    """Add an agent to an existing config, keeping its comments.

    False if it is there already."""
    path = root / CONFIG_NAME
    config = load(root)
    if agent in config.agents:
        return False
    text = path.read_text(encoding="utf-8")
    flow = re.compile(r"^agents:\s*\[(.*)\]\s*$", re.M)
    match = flow.search(text)
    if match:
        names = [n.strip() for n in match.group(1).split(",") if n.strip()]
        text = (
            text[: match.start()]
            + f"agents: [{', '.join(names + [agent])}]"
            + text[match.end() :]
        )
    elif re.search(r"^agents:", text, re.M):
        raise ConfigError(f"{path}: add `{agent}` to `agents` by hand")
    else:
        text = f"agents: [{agent}]\n" + text
    path.write_text(text, encoding="utf-8")
    return True


def _opt_str(data: dict[str, Any], key: str, path: Path) -> str | None:
    value = data.get(key)
    if value is None or value == "":
        return None
    if not isinstance(value, (str, int, float)):
        raise ConfigError(f"{path}: `{key}` must be a single value")
    return str(value)


def replacements(config: Config) -> dict[Path, Path]:
    """`replace` as absolute paths: target in the folder -> source on the host."""
    result = {}
    for target, source in config.replace.items():
        target_path = Path(os.path.normpath(config.root / target))
        if target_path != config.root and config.root not in target_path.parents:
            raise ConfigError(f"replace: `{target}` is outside this folder")
        source_path = Path(source).expanduser()
        if not source_path.is_absolute():
            source_path = config.config_dir / source_path
        if not source_path.exists():
            raise ConfigError(f"replace: `{source}` (for `{target}`) does not exist")
        result[target_path] = checked_source(
            source_path, config.root, f"replace: `{source}`"
        )
    return result


def checked_source(path: Path, root: Path, what: str) -> Path:
    """A host path to mount, refused when it lies in the folder (where the
    agent can write) and reaches elsewhere through a link: the agent could
    otherwise point it at any file on this machine before the next start."""
    absolute = Path(os.path.normpath(path))
    real_root = root.resolve()
    # The first part of the path that leads into the folder, however it is
    # spelled (/tmp for /private/tmp, a link of yours to the folder): from
    # there on, every part must be what it seems.
    parts = absolute.parts
    for count in range(1, len(parts) + 1):
        real = Path(*parts[:count]).resolve()
        if real == real_root or real_root in real.parents:
            expected = real.joinpath(*parts[count:])
            break
    else:
        return absolute.resolve()  # outside the folder: the agent cannot change it
    if absolute.resolve() != expected:
        raise ConfigError(
            f"{what} is a symbolic link, or inside one, in this folder; agbox does "
            "not follow links the agent could have changed: replace it with the "
            "real file"
        )
    return expected


def read_host_values(config: Config) -> dict[str, str]:
    """Run the `host_values` commands here on the host; one line of output each."""
    import subprocess

    values = {}
    for name, command in config.host_values.items():
        try:
            # Not in the folder: the agent could plant files there that the
            # command would read or run.
            home = config_home()
            home.mkdir(parents=True, exist_ok=True)
            result = subprocess.run(
                ["sh", "-c", command],
                cwd=home,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            raise ConfigError(f"host_values: `{name}` took longer than 30s") from None
        value = result.stdout.strip()
        if result.returncode != 0 or not value:
            detail = result.stderr.strip() or "no output"
            raise ConfigError(f"host_values: `{name}` failed ({detail})")
        if "\n" in value:
            raise ConfigError(f"host_values: `{name}` printed more than one line")
        values[name] = value
    return values


def _host_values(data: dict[str, Any], path: Path) -> dict[str, str]:
    values = _str_map(data, "host_values", path)
    for name in values:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise ConfigError(
                f"{path}: host_values: `{name}` is not a valid variable name"
            )
    return values


def _agent_settings(data: dict[str, Any], path: Path) -> dict[str, dict]:
    from .agents import AGENTS

    value = data.get("agent_settings")
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(
        isinstance(v, dict) for v in value.values()
    ):
        raise ConfigError(
            f"{path}: `agent_settings` must map agent names to their settings"
        )
    unknown = sorted(set(value) - set(AGENTS))
    if unknown:
        raise ConfigError(
            f"{path}: agent_settings: unknown agent(s): {', '.join(unknown)}"
        )
    return value


def _choice(
    data: dict[str, Any], key: str, choices: tuple[str, ...], path: Path
) -> str:
    value = data.get(key)
    if value is None or value == "":
        return choices[0]
    if value not in choices:
        raise ConfigError(f"{path}: `{key}` must be one of: {', '.join(choices)}")
    return str(value)


def _git_identity(data: dict[str, Any], path: Path) -> dict[str, str]:
    values = _str_map(data, "git_identity", path)
    unknown = sorted(set(values) - {"name", "email"})
    if unknown:
        raise ConfigError(
            f"{path}: git_identity: only `name` and `email` (not {', '.join(unknown)})"
        )
    return {k: v for k, v in values.items() if v}


def _git_repos(data: dict[str, Any], path: Path) -> list[str]:
    """Each repository as https://host/path.git, once."""
    from . import gitrepos

    repos: list[str] = []
    for entry in _str_list(data, "git_repos", path):
        repo = gitrepos.parse(entry)
        if repo is None:
            raise ConfigError(
                f"{path}: git_repos: `{entry}` is not a repository URL agbox can "
                "take (e.g. https://bitbucket.org/team/app.git or "
                "git@bitbucket.org:team/app.git)"
            )
        if repo.url not in repos:
            repos.append(repo.url)
    return repos


def _agent_login(data: dict[str, Any], agents: list[str], path: Path) -> str:
    value = data.get("agent_login")
    if value is None or value == "":
        return LOGIN_SANDBOX
    if value not in (LOGIN_SANDBOX, LOGIN_HOST):
        raise ConfigError(
            f"{path}: `agent_login` must be `{LOGIN_SANDBOX}` or `{LOGIN_HOST}`"
        )
    unable = [name for name in agents if AGENTS[name].credential is None]
    if value == LOGIN_HOST and unable:
        raise ConfigError(
            f"{path}: `agent_login: {LOGIN_HOST}` is not available for "
            + ", ".join(unable)
        )
    return str(value)


def _bool(data: dict[str, Any], key: str, path: Path, default: bool = False) -> bool:
    value = data.get(key)
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ConfigError(f"{path}: `{key}` must be true or false")
    return value


def _str_map(data: dict[str, Any], key: str, path: Path) -> dict[str, str]:
    value = data.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(
        isinstance(k, str) and isinstance(v, (str, int, float))
        for k, v in value.items()
    ):
        raise ConfigError(f"{path}: `{key}` must be a mapping of names to values")
    return {k: str(v) for k, v in value.items()}


def _str_list(data: dict[str, Any], key: str, path: Path) -> list[str]:
    value = data.get(key)
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list) or not all(
        isinstance(v, (str, int, float)) for v in value
    ):
        raise ConfigError(f"{path}: `{key}` must be a list of strings")
    return [str(v) for v in value]
