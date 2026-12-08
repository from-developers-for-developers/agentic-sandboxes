# SPDX-License-Identifier: GPL-3.0-or-later
"""The folder's git remotes in the sandbox: SSH host aliases, host keys, and
tokens kept on this machine.

At each start agbox reads the folder's remotes on this machine, from its git
config (read-only in the sandbox), and, for any host alike:

- resolves an SSH remote's host as your ssh does (`ssh -G`): a remote written
  with an alias of your ~/.ssh/config (`git@work-git:team/app.git`) reaches
  the host, user and port the alias names, and the host's key comes from your
  own known_hosts, so the sandbox trusts the host you already trust;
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
SSH_PORT = 22
# The user name a token goes with, unless you give another: hosts that take
# any name with a token take this one too.
DEFAULT_USER = "x-token-auth"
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

    @property
    def url(self) -> str:
        return f"https://{self.host}/{self.path}.git"

    @property
    def endpoint(self) -> str:
        """Where git in the sandbox sends it: the proxy's git port."""
        return f"http://127.0.0.1:{GIT_PORT}/{self.host}/{self.path}.git"


@dataclass(frozen=True)
class Ssh:
    """Where an SSH remote really goes, as your ssh resolves its host."""

    user: str
    hostname: str  # lower case
    port: int
    known_hosts_files: tuple[str, ...] = ()
    identity_files: tuple[str, ...] = ()  # the keys your ssh offers there

    def url(self, path: str, scp: bool = False) -> str:
        """The URL for `path` on this host. An SCP-style path (`scp`) is
        relative to the user's home there: kept so, as `user@host:path`, or
        `ssh://user@host:port/~/path` when a port must be named."""
        if scp and self.port == SSH_PORT:
            return f"{self.user}@{self.hostname}:{path}"
        port = f":{self.port}" if self.port != SSH_PORT else ""
        return f"ssh://{self.user}@{self.hostname}{port}/{'~/' if scp else ''}{path}"

    @property
    def known_hosts_name(self) -> str:
        if self.port == SSH_PORT:
            return self.hostname
        return f"[{self.hostname}]:{self.port}"


@dataclass(frozen=True)
class Remote:
    name: str
    url: str  # as written in the git config
    repo: Repo | None  # the repository, by its HTTPS address
    ssh: Ssh | None = None  # an SSH URL's host, resolved
    path: str = ""  # an SSH URL's path, as written
    scp: bool = False  # written as [user@]host:path, its path relative
    # The URL held a password or token (see secret_user): `url` has it
    # masked, and the remote gets nothing.
    secret: bool = False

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


@dataclass(frozen=True, order=True)
class Pattern:
    """A `git.access` repository pattern: host/path (that repository) or
    host/path/* (the repositories under it; host/* for every one there)."""

    host: str
    path: str  # "" for host/*
    under: bool  # path/* rather than path itself

    def matches(self, repo: Repo) -> bool:
        """Compared as hosts compare paths: case-insensitively, without
        trailing `.git` (as the proxy's git port does)."""
        if repo.host.lower() != self.host:
            return False
        path, mine = repo_key(repo.path), repo_key(self.path)
        if not self.under:
            return path == mine
        return not mine or path.startswith(mine + "/")

    @property
    def text(self) -> str:
        return (
            self.host
            + (f"/{self.path}" if self.path else "")
            + ("/*" if self.under else "")
        )


def repo_key(path: str) -> str:
    """A repository path as compared: lower case, without trailing `.git`
    (team/App.git.git and team/app are one repository to a git host). Keep
    in step with sandbox_proxy.repo_key."""
    path = path.lower()
    while path.endswith(".git"):
        path = path[: -len(".git")]
    return path


def pattern(text: str) -> Pattern | None:
    """The pattern `text` names, or None when it isn't one."""
    host, _, rest = text.strip().partition("/")
    host = host.lower()
    if not _HOST.fullmatch(host) or not rest:
        return None
    under = rest == "*" or rest.endswith("/*")
    path = "" if rest == "*" else rest[: -len("/*")] if under else rest
    if path.endswith(".git"):
        path = path[: -len(".git")]
    if path:
        segments = path.split("/")
        if not all(_SEGMENT.fullmatch(s) and s not in (".", "..") for s in segments):
            return None
        if not under and len(segments) < 2:  # noqa: PLR2004
            return None
    return Pattern(host, path, under)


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


Resolver = Callable[[str, str, int], "Ssh | None"]


def resolve_ssh(host: str, user: str, port: int) -> Ssh | None:
    """Where ssh on this machine connects for `host` (an alias or a name),
    with the user and port the URL gives, if any: `ssh -G`."""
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
    values: dict[str, str] = {}
    files: list[str] = []
    identities: list[str] = []
    for line in out.splitlines():
        name, _, value = line.partition(" ")
        name = name.lower()
        if name in ("userknownhostsfile", "globalknownhostsfile"):
            files += value.split()
        elif name == "identityfile":
            identities.append(value.strip())
        else:
            values.setdefault(name, value.strip())
    hostname = values.get("hostname", "").lower()
    resolved_user = values.get("user", "")
    port_text = values.get("port", str(SSH_PORT))
    if (
        not _HOST.fullmatch(hostname)
        or not _USER.fullmatch(resolved_user)
        or not port_text.isdigit()
    ):
        return None
    return Ssh(resolved_user, hostname, int(port_text), tuple(files), tuple(identities))


def remote(name: str, url: str, resolve: Resolver | None = None) -> Remote:
    """A remote with its repository and, for SSH, where it really goes; one
    whose URL holds a secret gets it masked and nothing else."""
    if secret_user(url):
        return Remote(name, masked(url), None, secret=True)
    split = _split(url)
    if split is None:
        return Remote(name, url, None)
    scheme, user, host, port, path = split
    if scheme == "https":
        return Remote(name, url, parse(url))
    ssh = (resolve or resolve_ssh)(host, user, port)
    if ssh is None:
        return Remote(name, url, parse(url))
    repo_path = _path(path)
    repo = Repo(https_host(ssh.hostname), repo_path) if repo_path else None
    scp = not url.strip().startswith("ssh://")
    return Remote(name, url, repo, ssh, path if scp else path.lstrip("/"), scp)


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


def known_host_lines(ssh: Ssh) -> list[str]:
    """The lines of your known_hosts files for this host (`ssh-keygen -F`),
    hashed ones included."""
    lines: list[str] = []
    for name in ssh.known_hosts_files:
        path = Path(name).expanduser()
        if not path.is_file():
            continue
        try:
            out = subprocess.run(
                ["ssh-keygen", "-F", ssh.known_hosts_name, "-f", str(path)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for line in out.splitlines():
            line = line.strip()
            usable = line and not line.startswith("#") and line.isprintable()
            if usable and line not in lines:
                lines.append(line)
    return lines


def differs(url: str, ssh: Ssh) -> bool:
    """Whether ssh in the sandbox, which has none of your ssh config, would
    go elsewhere than `ssh` for this URL."""
    split = _split(url)
    if split is None:
        return False
    _, user, host, port, _ = split
    return (
        host.lower() != ssh.hostname
        or (port or SSH_PORT) != ssh.port
        or user != ssh.user
    )
