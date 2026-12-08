# SPDX-License-Identifier: GPL-3.0-or-later
"""The folder's git remotes in the sandbox: SSH host aliases, host keys, and
tokens kept on this machine.

At each start agbox reads the folder's remotes on this machine, from its git
config (read-only in the sandbox), and, for any host alike:

- resolves an SSH remote's host as your ssh does (`ssh -G`): a remote written
  with an alias of your ~/.ssh/config (`git@work-git:team/app.git`) reaches
  the host, user and port the alias names, and the host's key comes from your
  own known_hosts, so the sandbox trusts the host you already trust;
- sends the remotes you stored a token for (`agbox token set git REMOTE`) to
  the proxy's git port (`url.<port>.insteadOf`), which passes on only their
  git requests, over HTTPS, with the token added. The agent never holds it.

A token is stored for one repository and one folder: a remote the agent
could point elsewhere (another folder's repository) gets none.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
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

    def url(self, path: str) -> str:
        port = f":{self.port}" if self.port != SSH_PORT else ""
        return f"ssh://{self.user}@{self.hostname}{port}/{path}"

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

    @property
    def shown(self) -> str:
        return f"{self.repo.host}/{self.repo.path}" if self.repo else self.url


@dataclass
class Setup:
    """What the sandbox gets for the folder's remotes."""

    tokens: list[tuple[Repo, str]] = field(default_factory=list)  # "user:token"
    rewrites: list[tuple[str, str]] = field(default_factory=list)  # (to, prefix)
    known_hosts: list[str] = field(default_factory=list)
    # SSH hosts whose key isn't in your known_hosts: ssh in the sandbox refuses
    # them until you connect once on this machine.
    unknown_hosts: list[str] = field(default_factory=list)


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
    for line in out.splitlines():
        name, _, value = line.partition(" ")
        name = name.lower()
        if name in ("userknownhostsfile", "globalknownhostsfile"):
            files += value.split()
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
    return Ssh(resolved_user, hostname, int(port_text), tuple(files))


def remote(name: str, url: str, resolve: Resolver | None = None) -> Remote:
    """A remote with its repository and, for SSH, where it really goes."""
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
    return Remote(name, url, repo, ssh, path.lstrip("/"))


def token_name(folder: str, repo: Repo) -> str:
    """The name a repository's token is stored under for one folder
    (credentials.store): no "/", so it is also a file name."""
    return f"git:{folder}:{repo.host}:{repo.path.replace('/', ':')}"


def _config_file(root: Path) -> Path | None:
    """The folder's git config file: .git/config, or, where .git is a file
    (a worktree, a submodule), the config of the git directory it names,
    the main one's for a worktree."""
    dot_git = root / ".git"
    if dot_git.is_symlink():
        return None
    if dot_git.is_dir():
        gitdir = dot_git
    elif dot_git.is_file():
        try:
            first = dot_git.read_text(encoding="utf-8").splitlines()[:1]
        except (OSError, UnicodeDecodeError):
            return None
        if not first or not first[0].startswith("gitdir: "):
            return None
        gitdir = (root / first[0][len("gitdir: ") :].strip()).resolve()
        common = gitdir / "commondir"
        if common.is_file():
            try:
                text = common.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeDecodeError):
                return None
            gitdir = (gitdir / text).resolve()
    else:
        return None
    config = gitdir / "config"
    return config if config.is_file() and not config.is_symlink() else None


def remotes(root: Path) -> list[tuple[str, str]]:
    """(name, url) of the folder's git remotes, push URLs too, read from its
    git config as a file: no includes, nothing git would run."""
    config = _config_file(root)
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
        if name and url and (name, url) not in found:
            found.append((name, url))
    return found


def read(root: Path, resolve: Resolver | None = None) -> list[Remote]:
    """The folder's remotes, SSH hosts resolved."""
    return [remote(name, url, resolve) for name, url in remotes(root)]


def _usual_spellings(repo: Repo) -> list[str]:
    """A repository's usual URLs, each ending in `.git`: git matches a
    prefix, so `…/team/app` would also take `…/team/app-docs`."""
    return [
        f"https://{repo.host}/{repo.path}.git",
        f"git@{repo.host}:{repo.path}.git",
        f"ssh://git@{repo.host}/{repo.path}.git",
    ]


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


def _differs(url: str, ssh: Ssh) -> bool:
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


def setup(
    found: list[Remote],
    token_for: Callable[[Repo], str | None],
    reachable: Callable[[str], bool] = lambda host: True,
    host_keys: Callable[[Ssh], list[str]] = known_host_lines,
) -> Setup:
    """What the sandbox gets: the remotes with a stored token go to the git
    port; an SSH remote whose host is an alias, or that relies on your ssh
    config for its user or port, is written out in full; the SSH hosts' keys
    come from your known_hosts (for hosts the sandbox may reach)."""
    result = Setup()
    with_token: set[Repo] = set()
    for item in found:
        if item.repo is None or item.repo in with_token:
            continue
        secret = token_for(item.repo)
        if secret is not None:
            with_token.add(item.repo)
            result.tokens.append((item.repo, secret))
    pairs = result.rewrites
    for repo, _ in result.tokens:
        pairs += [(repo.endpoint, p) for p in _usual_spellings(repo)]
    seen: set[str] = set()
    for item in found:
        if item.repo is not None and item.repo in with_token:
            if (item.repo.endpoint, item.url) not in pairs:
                pairs.append((item.repo.endpoint, item.url))
            continue
        ssh = item.ssh
        if ssh is None:
            continue
        if _differs(item.url, ssh) and (ssh.url(item.path), item.url) not in pairs:
            pairs.append((ssh.url(item.path), item.url))
        name = ssh.known_hosts_name
        if name in seen or not reachable(ssh.hostname):
            continue
        seen.add(name)
        lines = host_keys(ssh)
        result.known_hosts += [x for x in lines if x not in result.known_hosts]
        if not lines:
            result.unknown_hosts.append(name)
    return result
