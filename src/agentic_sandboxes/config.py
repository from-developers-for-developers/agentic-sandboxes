# SPDX-License-Identifier: GPL-3.0-or-later
"""agbox.yaml: only what is needed to bootstrap the sandbox.

Anything else is plain Docker Compose and belongs in agbox.local.yaml.
"""

from __future__ import annotations

import errno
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
    "auth",
    "git",
    "hidden",
    "replace",
    "host_values",
    "agent_settings",
    "agent_login",
    "install",
    "self_analysis",
)

# Settings agbox no longer has, and what to write instead.
RENAMED = {
    "agent_credentials": (
        "`agent_credentials` is now `agent_login`: write `agent_login: host` for "
        "`proxy`, `sandbox` for empty"
    ),
    "ssh_key": (
        "`ssh_key` is now an `auth` entry that `git.access` uses: write\n"
        "  auth:\n    deploy:\n      ssh: {value}\n"
        '  git:\n    access:\n      "*": deploy'
    ),
    "ssh_agent": (
        "`ssh_agent` is now an `auth` entry that `git.access` uses: write\n"
        "  auth:\n    deploy:\n      ssh: {value}\n"
        '  git:\n    access:\n      "*": deploy\n'
        "(the public key line or .pub file; agbox finds the SSH agent that holds it)"
    ),
    "ssh_agent_socket": (
        "`ssh_agent_socket` is gone: agbox finds the SSH agent that holds your key "
        "by itself; remove it"
    ),
    "git_identity": (
        "`git_identity` is now `identity` under `git`: write\n"
        "  git:\n    identity:\n      name: …\n      email: …"
    ),
}
# An `auth` entry's name, and how `git.access` names every remote.
AUTH_NAME = re.compile(r"[A-Za-z0-9_-]+")
EVERY_REMOTE = "*"
# What `token:` may say: where the token comes from. Only this one yet.
TOKEN_STORED = "stored"
# Where a token of the global settings' `auth` is stored (auth_token_name).
GLOBAL_SCOPE = "global"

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

# ---- Git and credentials

# Credentials the sandbox may use, each under a name of your choice. Their
# secrets stay on this machine:
#   ssh: a key from your SSH agent (1Password, ssh-agent, …): its public key,
#        an `ssh-ed25519 AAAA…` line or a .pub file. agbox finds the agent
#        that holds it, and the private key never enters the sandbox. (A
#        private key file works too, but is copied in, where the agent can
#        read it.)
#   token: stored  a token kept in your Keychain (elsewhere ~/.config/agbox);
#        agbox asks for it at the first start, or `agbox auth set NAME`.
# Best: a key or token for these repositories only (a deploy key, a
# repository or project access token). E.g.:
#   auth:
#     deploy:
#       ssh: ~/.ssh/app_deploy.pub
#     work-token:
#       token: stored
auth:{auth}

git:
  # The name and email on the agent's commits. Empty: yours, read from git on
  # this machine at every start.
  identity:{identity}
  # Which credential each of the folder's git remotes uses, by the remote's
  # name (origin), a repository pattern (git.example.com/team/*), or "*" for
  # every remote (SSH keys only). A token goes only to the repositories listed
  # (a pattern: every one under it, with a remote or not); an SSH key can sign
  # for any host the sandbox reaches, so give it a key of its own.
  # Remotes work as on this machine: an alias of your ~/.ssh/config is
  # resolved, and SSH hosts' keys come from your known_hosts. E.g.:
  #   access:
  #     origin: deploy
  access:{access}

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


@dataclass(frozen=True)
class Auth:
    """One `auth` entry: where a credential comes from, never its secret."""

    name: str
    # Where its token is stored (`auth_token_name`): GLOBAL_SCOPE for your
    # global settings' entries, else the folder's id.
    scope: str
    # Relative paths resolve from here (the settings file's folder).
    base: Path
    ssh: str | None = None  # a public key line, a .pub file or a private key file
    agent: str | None = None  # the SSH agent's socket, rarely needed
    token: bool = False  # `token: stored`

    @property
    def token_name(self) -> str:
        """The name its token is stored under (credentials.store)."""
        return f"auth:{self.scope}:{self.name}"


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
    # Credentials by name: the folder's own and your global settings'.
    auth: dict[str, Auth] = field(default_factory=dict)
    git_identity: dict[str, str] = field(default_factory=dict)  # git.identity
    git_access: dict[str, str] = field(default_factory=dict)  # remote/pattern -> auth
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
        return _folder_id(self.root)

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
    for old, hint in RENAMED.items():
        if old in data:
            value = data[old]
            shown = value[0] if isinstance(value, list) and value else value
            raise ConfigError(f"{path}: {hint.format(value=shown or '~/.ssh/KEY.pub')}")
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
    is_global = settings is not None and settings != root
    scope = GLOBAL_SCOPE if is_global else _folder_id(root)
    auth = _auth(data, path, scope, where)
    if not is_global:
        # Your global settings' credentials, under the folder's own.
        auth = {**_global_auth(), **auth}
    git = _git(data, path)
    access = _access(git, path, auth)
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
        auth=auth,
        git_identity=_git_identity(git, path),
        git_access=access,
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
    agent_login: str = "sandbox",
    auth: dict[str, dict[str, str]] | None = None,
    access: dict[str, str] | None = None,
) -> str:
    """agbox.yaml with these values and all the explaining comments."""
    hidden = DEFAULT_HIDDEN if hidden is None else hidden
    identity = "".join(
        f"\n    {k}: {_scalar(v)}" for k, v in (git_identity or {}).items() if v
    )
    auth_text = "".join(
        f"\n  {name}:" + "".join(f"\n    {k}: {_scalar(v)}" for k, v in entry.items())
        for name, entry in (auth or {}).items()
    )
    access_text = "".join(
        f"\n    {_scalar(k)}: {_scalar(v)}" for k, v in (access or {}).items()
    )
    return TEMPLATE.format(
        agents="[" + ", ".join(agents) + "]",
        default_agent=agents[0],
        image=f" {_scalar(image)}" if image else "",
        services="[" + ", ".join(_scalar(s) for s in services or []) + "]",
        network=f" {_scalar(network)}" if network else "",
        hidden="\n".join(f"  - {_scalar(p)}" for p in hidden) if hidden else "  []",
        identity=identity,
        outbound=outbound,
        auth=auth_text or " {}",
        access=access_text or " {}",
        agent_login=agent_login,
    ).replace("hidden:\n  []", "hidden: []")


def _scalar(value: str) -> str:
    """A YAML scalar, quoted only when it has to be."""
    try:
        plain = yaml.safe_load(value) == value
    except yaml.YAMLError:
        plain = False
    return value if plain and value[:1] not in "*&!|>%@`" else json.dumps(value)


def create(root: Path, agents: str | Sequence[str], **values: Any) -> str:
    """Write agbox.yaml; agents is a name or a list (the first is the default).
    Returns the text written."""
    text = render([agents] if isinstance(agents, str) else list(agents), **values)
    write_in_folder(root / CONFIG_NAME, text)
    return text


def refuse_link(path: Path) -> None:
    """Stop before agbox reads or writes a file of the folder that is a
    symbolic link (one the agent could have made, pointing anywhere)."""
    if path.is_symlink():
        raise ConfigError(
            f"{path} is a symbolic link; agbox doesn't write through links in "
            "the folder: remove it (or replace it with the file) and try again"
        )


def write_in_folder(path: Path, text: str, append: bool = False) -> None:
    """Write (or append to) a file of the project folder from this machine,
    never through a link: refused when the file is one, dangling or not, and
    opened with O_NOFOLLOW, so one made in between fails too."""
    refuse_link(path)
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    flags |= os.O_APPEND if append else os.O_TRUNC
    try:
        descriptor = os.open(path, flags, 0o644)
    except OSError as error:
        if error.errno == errno.ELOOP:
            refuse_link(path)  # made in between
            raise ConfigError(f"{path} is a symbolic link; remove it") from None
        raise
    with os.fdopen(descriptor, "a" if append else "w", encoding="utf-8") as handle:
        handle.write(text)


def add_agent(root: Path, agent: str) -> bool:
    """Add an agent to an existing config, keeping its comments.

    False if it is there already."""
    path = root / CONFIG_NAME
    refuse_link(path)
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
    write_in_folder(path, text)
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


def _git(data: dict[str, Any], path: Path) -> dict[str, Any]:
    value = data.get("git")
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{path}: `git` must be a mapping (identity, access)")
    unknown = sorted(set(value) - {"identity", "access"})
    if unknown:
        raise ConfigError(
            f"{path}: git: only `identity` and `access` (not {', '.join(unknown)})"
        )
    return value


def _git_identity(git: dict[str, Any], path: Path) -> dict[str, str]:
    values = _str_map(git, "identity", path)
    unknown = sorted(set(values) - {"name", "email"})
    if unknown:
        raise ConfigError(
            f"{path}: git.identity: only `name` and `email` (not {', '.join(unknown)})"
        )
    return {k: v for k, v in values.items() if v}


def _folder_id(root: Path) -> str:
    digest = hashlib.sha256(str(root).encode()).hexdigest()[:6]
    return f"{docker_name(root.name)}-{digest}"


def _auth(data: dict[str, Any], path: Path, scope: str, base: Path) -> dict[str, Auth]:
    value = data.get("auth")
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{path}: `auth` must be a mapping of names to credentials")
    found = {}
    for name, entry in value.items():
        where = f"{path}: auth: `{name}`"
        if not isinstance(name, str) or not AUTH_NAME.fullmatch(name):
            raise ConfigError(f"{where}: a name is letters, digits, `-` and `_`")
        if (
            not isinstance(entry, dict)
            or len(entry) != 1
            or not (set(entry) <= {"ssh", "token"})
        ):
            raise ConfigError(
                f"{where}: give exactly one of `ssh: <public key or .pub file>` "
                f"or `token: {TOKEN_STORED}`"
            )
        if "token" in entry:
            if entry["token"] != TOKEN_STORED:
                raise ConfigError(
                    f"{where}: `token: {TOKEN_STORED}` is the only kind yet: the "
                    "token is kept on this machine (`agbox auth set "
                    f"{name}`), never written here"
                )
            found[name] = Auth(name, scope, base, token=True)
            continue
        ssh = entry["ssh"]
        if isinstance(ssh, dict):  # the long form: {key: …, agent: …}
            extra = sorted(set(ssh) - {"key", "agent"})
            if extra or not isinstance(ssh.get("key"), str) or not ssh["key"]:
                raise ConfigError(
                    f"{where}: ssh: `key` (a public key or file) and, if needed, "
                    "`agent` (your SSH agent's socket)"
                )
            agent = ssh.get("agent")
            if agent is not None and not isinstance(agent, str):
                raise ConfigError(f"{where}: ssh.agent must be a socket's path")
            found[name] = Auth(name, scope, base, ssh=ssh["key"], agent=agent)
        elif isinstance(ssh, str) and ssh.strip():
            found[name] = Auth(name, scope, base, ssh=ssh.strip())
        else:
            raise ConfigError(f"{where}: ssh: a public key or a key file")
    return found


def _global_auth() -> dict[str, Auth]:
    """`auth` of your global settings, for folders with settings of their own."""
    folder = global_dir()
    path = folder / CONFIG_NAME
    if not path.is_file():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise ConfigError(f"{path}: {error}") from None
    if not isinstance(data, dict):
        return {}
    return _auth(data, path, GLOBAL_SCOPE, folder)


def access_pattern(key: str) -> bool:
    """Whether a `git.access` key is a repository pattern, not a remote."""
    return key == EVERY_REMOTE or ("." in key and "/" in key)


def _access(git: dict[str, Any], path: Path, auth: dict[str, Auth]) -> dict[str, str]:
    from . import gitrepos

    access = _str_map(git, "access", path)
    for key, name in access.items():
        if name not in auth:
            raise ConfigError(
                f"{path}: git.access: `{key}` uses `{name}`, which `auth` doesn't "
                f"have ({', '.join(auth) or 'none'})"
            )
        if key == EVERY_REMOTE and auth[name].token:
            raise ConfigError(
                f'{path}: git.access: `"*": {name}`: a token goes to the remotes '
                "you name, not to every remote; name the remote (`origin: "
                f"{name}`) or a pattern (`host/team/*: {name}`)"
            )
        if (
            access_pattern(key)
            and key != EVERY_REMOTE
            and (gitrepos.pattern(key) is None)
        ):
            raise ConfigError(
                f"{path}: git.access: `{key}` is not a repository pattern: "
                "host/path, or host/path/* for the repositories under it"
            )
    return access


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
