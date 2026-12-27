# SPDX-License-Identifier: GPL-3.0-or-later
"""The folder's git remotes, each named by its repository as reached over
HTTPS: the sandbox reaches every remote over HTTPS, an SSH one too.

At each start agbox reads the folder's remotes on this machine, from its git
config as a file, and, for any host alike:

- resolves an SSH remote's host as your ssh does (`ssh -G`): a remote written
  with an alias of your ~/.ssh/config (`git@work-git:team/app.git`) is the
  repository on the host the alias names;
- names each remote's repository, for `git.access` (see access.py).
"""

from __future__ import annotations

import os
import re
import subprocess
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

# The proxy's git port in the sandbox (sandbox_proxy.GIT_LISTEN).
GIT_PORT = 3130
# SSH's own port: an SSH URL that names another can't be mapped to HTTPS.
SSH_PORT = 22
SSH_OVER_HTTPS_PORT = 443
# The user name a token goes with, unless you give another: hosts that take
# any name with a token take this one too.
DEFAULT_USER = "x-token-auth"
# Hosts that do so: only the token is asked for.
TOKEN_ALONE = frozenset({"github.com", "gitlab.com", "bitbucket.org"})
HOW_TO_GET = (
    "best one for this repository only, allowed to read and write its contents "
    "(a repository or project access token, or a fine-grained token)"
)
_HOST = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")
# A host as written in an SSH URL, an alias of your ssh config included; never
# one ssh would read as an option, or that a `Match exec` could misuse.
_SSH_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")
_USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")
_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")
_SCP = re.compile(r"(?:([^@/:]+)@)?([^/:@]+):(?!//)(.+)")
# Labels hosts put before their name for SSH only: an SSH remote's HTTPS
# address is the name without it (ssh.example.com -> example.com).
_SSH_LABELS = ("ssh.", "altssh.")


@dataclass(frozen=True, order=True)
class Repo:
    """A repository as reached over HTTPS."""

    host: str  # lower case
    path: str  # team/app: no leading or trailing "/", no ".git"


@dataclass(frozen=True)
class Remote:
    name: str
    url: str  # as written in the git config
    repo: Repo | None  # the repository, by its HTTPS address
    # An SSH address (git@host:path, ssh://…): reached over HTTPS in the
    # sandbox, as `repo`.
    ssh: bool = False
    # The URL held a password or token (see secret_user): `url` has it
    # masked, and the remote gets nothing.
    secret: bool = False
    # An SSH URL's port other than 22 (ssh://git@host:7999/…; 443 of a
    # host's SSH-only name is mapped, _mapped_port): its HTTPS
    # address can't be told from it (the port goes, and Bitbucket Server
    # serves it under /scm/…), so `repo` is None and it gets no token.
    port: int = 0

    @property
    def https_unknown(self) -> str | None:
        """Why agbox can't send this SSH remote over HTTPS, with what to do;
        None when it can (or it is no SSH remote with a port)."""
        if not self.port:
            return None
        return (
            f"remote {self.name}: {self.url} is an SSH address with a port, "
            "whose HTTPS address agbox can't tell; use the remote's HTTPS "
            f"address instead: on this machine, git remote set-url {self.name} "
            "https://HOST/PATH.git (as your git host shows it for cloning)"
        )

    @property
    def catches_siblings(self) -> bool:
        """Whether git, which rewrites by prefix, would also send repositories
        whose name starts like this one's (`app` takes `app-docs`) where this
        remote's URL goes: a URL without `.git`."""
        return self.repo is not None and not self.url.rstrip("/").endswith(".git")

    @property
    def shown(self) -> str:
        return f"{self.repo.host}/{self.repo.path}" if self.repo else self.url


# A user part longer than this, or with anything but a user name's
# characters (a ":" for one), is taken for a password or token.
MAX_USER = 32
# A user part at least this long that mixes letters and digits reads as a
# token rather than a user name.
TOKEN_LIKE = 16


def secret_user(url: str) -> bool:
    """Whether a URL's user part looks like a secret (`user:password@`, a
    token as user name) rather than a plain user name."""
    url = url.strip()
    if "://" in url:
        authority, _, path = url.partition("://")[2].partition("/")
        user = authority.rpartition("@")[0] if "@" in authority else ""
    else:
        match = _SCP.fullmatch(url)
        user = (match.group(1) or "") if match else ""
        path = match.group(3) if match else ""
    if not user:
        return False
    if len(user) > MAX_USER or not _USER.fullmatch(user):
        return True
    # A name the path repeats (https://org@host/org/app) is the account's,
    # however it is spelled.
    segments = re.split(r"[?#]", path, maxsplit=1)[0].split("/")
    if user.lower() in (s.lower() for s in segments):
        return False
    return (
        len(user) >= TOKEN_LIKE
        and any(c.isdigit() for c in user)
        and any(c.isalpha() for c in user)
    )


def masked(url: str) -> str:
    """The URL with its user part replaced by `***`."""
    if "://" in url:
        scheme, _, rest = url.partition("://")
        authority, slash, path = rest.partition("/")
        if "@" in authority:
            authority = "***@" + authority.rpartition("@")[2]
        return f"{scheme}://{authority}{slash}{path}"
    user, at, rest = url.partition("@")
    return f"***@{rest}" if at else url


def _split(url: str) -> tuple[str, str, str, int, str] | None:
    """(scheme, user, host, port, path) of an HTTPS or SSH URL; None for any
    other, or one with a query, fragment, backslash or whitespace inside."""
    url = url.strip()
    if any(c in url for c in "?#\\") or re.search(r"\s", url):
        return None
    if url.startswith(("https://", "ssh://")):
        scheme, _, rest = url.partition("://")
        authority, _, path = rest.partition("/")
        user, _, hostport = authority.rpartition("@")
        host, _, port_text = hostport.partition(":")
        if port_text and not port_text.isdigit():
            return None
        port = int(port_text) if port_text else 0
        if scheme == "https" and port:
            return None  # a port: not a usual git host, left out
        return scheme, user, host, port, path
    match = _SCP.fullmatch(url)
    if not match:
        return None
    return "ssh", match.group(1) or "", match.group(2), 0, match.group(3)


def _path(path: str) -> str | None:
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[: -len(".git")]
    segments = path.split("/")
    if len(segments) < 2 or not all(  # noqa: PLR2004
        _SEGMENT.fullmatch(s) and s not in (".", "..") for s in segments
    ):
        return None
    return path


def repo_key(path: str) -> str:
    """A repository path as compared: lower case, without trailing `.git`
    (team/App.git.git and team/app are one repository to a git host). Keep
    in step with sandbox_proxy.repo_key."""
    path = path.lower()
    while path.endswith(".git"):
        path = path[: -len(".git")]
    return path


def https_host(ssh_hostname: str) -> str:
    """The HTTPS host of an SSH host name: without an SSH-only label."""
    for label in _SSH_LABELS:
        rest = ssh_hostname[len(label) :]
        if ssh_hostname.startswith(label) and "." in rest:
            return rest
    return ssh_hostname


def parse(url: str) -> Repo | None:
    """The repository an HTTPS or SSH URL names, its host taken as written;
    None when it isn't one agbox can take: a host name, and a path of two or
    more plain segments."""
    split = _split(url)
    if split is None:
        return None
    scheme, _, host, _, path = split
    host = host.lower()
    repo_path = _path(path)
    if not _HOST.fullmatch(host) or repo_path is None:
        return None
    return Repo(https_host(host) if scheme == "ssh" else host, repo_path)


Resolver = Callable[[str, str, int], "str | None"]


def resolve_ssh(host: str, user: str, port: int) -> str | None:
    """The host name ssh on this machine connects to for `host` (an alias or
    a name), with the user and port the URL gives, if any: `ssh -G`."""
    if not _SSH_NAME.fullmatch(host) or (user and not _USER.fullmatch(user)):
        return None
    args = ["ssh", "-G"]
    if user:
        args += ["-l", user]
    if port:
        args += ["-p", str(port)]
    try:
        out = subprocess.run(
            [*args, "--", host],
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
        if name.lower() == "hostname":
            hostname = value.strip().lower()
            return hostname if _HOST.fullmatch(hostname) else None
    return None


def remote(name: str, url: str, resolve: Resolver | None = None) -> Remote:
    """A remote with its repository, an SSH one's host resolved as your ssh
    does; one whose URL holds a secret gets it masked and nothing else."""
    if secret_user(url):
        return Remote(name, masked(url), None, secret=True)
    split = _split(url)
    if split is None:
        return Remote(name, url, None)
    scheme, user, host, port, path = split
    if scheme == "https":
        return Remote(name, url, parse(url))
    if not _mapped_port(host, port):
        return Remote(name, url, None, ssh=True, port=port)
    hostname = (resolve or resolve_ssh)(host, user, port)
    repo_path = _path(path)
    if hostname is None or repo_path is None:
        return Remote(name, url, parse(url), ssh=True)
    return Remote(name, url, Repo(https_host(hostname), repo_path), ssh=True)


def _mapped_port(host: str, port: int) -> bool:
    """Whether an SSH URL's port leaves its HTTPS address known: none, SSH's
    own, or 443 of a host's SSH-only name (ssh.github.com, altssh.gitlab.com),
    which serves the host's repositories at their usual paths."""
    if port in (0, SSH_PORT):
        return True
    return port == SSH_OVER_HTTPS_PORT and host.lower().startswith(_SSH_LABELS)


def _line(path: Path) -> str | None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return None
    return lines[0].strip() if lines else None


def _inside(path: Path, folder: Path) -> bool:
    return path == folder or folder in path.parents


def _git_config(root: Path) -> tuple[Path | None, str]:
    """The folder's git config file, and why there is none ("" when the
    folder simply has no git). Where .git is a file (a worktree, a
    submodule), the git directory it names is followed only when it belongs
    to this folder: inside it (the agent's own, like a .git folder), a
    worktree of a repository whose `worktrees/NAME/gitdir` names this
    folder's .git, or a submodule's git directory whose `core.worktree` is
    this folder. Never another repository of yours an agent named."""
    dot_git = root / ".git"
    real = root.resolve()
    if dot_git.is_symlink():
        return None, ".git is a link; its remotes are not read"
    if dot_git.is_dir():
        gitdir = dot_git
    elif dot_git.is_file():
        first = _line(dot_git)
        if not first or not first.startswith("gitdir: "):
            return None, ".git is a file that names no git directory"
        gitdir = (root / first[len("gitdir: ") :]).resolve()
        refused = (
            f".git names {gitdir}, a git directory that doesn't belong to this "
            "folder; its remotes are not read"
        )
        common_text = _line(gitdir / "commondir")
        if common_text is not None:  # a worktree
            common = (gitdir / common_text).resolve()
            if not _inside(common, real):
                # A real worktree's git directory is the repository's, outside
                # this folder: files the agent wrote here can't stand for it.
                if _inside(gitdir, real):
                    return None, refused
                back = _line(gitdir / "gitdir")
                points_back = back is not None and (
                    (gitdir / back).resolve() == (real / ".git")
                )
                if gitdir.parent != common / "worktrees" or not points_back:
                    return None, refused
            gitdir = common
        elif not _inside(gitdir, real):  # a submodule
            worktree = _config_value(gitdir / "config", "core.worktree")
            if worktree is None or (gitdir / worktree).resolve() != real:
                return None, refused
    else:
        return None, ""
    config = gitdir / "config"
    if not config.is_file() or config.is_symlink():
        return None, ""
    return config, ""


def _config_value(path: Path, key: str) -> str | None:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        result = subprocess.run(
            ["git", "config", "--file", str(path), "--no-includes", "--get", key],
            capture_output=True,
            text=True,
            env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"},
            check=False,
        )
    except OSError:
        return None
    value = result.stdout.strip()
    return value if result.returncode == 0 and value else None


def unreadable(root: Path) -> str:
    """Why the folder's remotes can't be read, to warn at start; "" when they
    can, or the folder has no git."""
    return _git_config(root)[1]


def remotes(root: Path) -> list[tuple[str, str]]:
    """(name, url) of the folder's git remotes, push URLs too, read from its
    git config as a file: no includes, nothing git would run."""
    config, _ = _git_config(root)
    if config is None:
        return []
    try:
        result = subprocess.run(
            [
                "git",
                "config",
                "--file",
                str(config),
                "--no-includes",
                "--get-regexp",
                r"^remote\..*\.(url|pushurl)$",
            ],
            capture_output=True,
            text=True,
            env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"},
            check=False,
        )
    except OSError:
        return []
    found = []
    for line in result.stdout.splitlines():
        key, _, url = line.partition(" ")
        name = key[len("remote.") :].rsplit(".", 1)[0]
        # Control characters (an escape sequence, a tab) make no git URL or
        # remote name, and could redraw what agbox prints: left out.
        if _control(name + url):
            continue
        if name and url and (name, url) not in found:
            found.append((name, url))
    return found


def _control(text: str) -> bool:
    return any(unicodedata.category(c)[0] == "C" for c in text)


def read(root: Path, resolve: Resolver | None = None) -> list[Remote]:
    """The folder's remotes, SSH hosts resolved."""
    return [remote(name, url, resolve) for name, url in remotes(root)]
