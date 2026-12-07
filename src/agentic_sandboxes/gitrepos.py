# SPDX-License-Identifier: GPL-3.0-or-later
"""`git_repos`: repositories git in the sandbox reaches with a token that stays
on this machine, through agbox's git port.

A repository is named by any URL git uses for it (`https://host/team/app.git`,
`git@host:team/app.git`, `ssh://git@host/team/app`); agbox keeps it as host
and path. In the sandbox, git sends those URLs to the proxy's git port
(`url.<port>.insteadOf`), which passes on only the listed repositories' git
requests, with the host's token added. Over SSH or HTTPS directly, the agent
holds no token for them. Tokens are stored per host on this machine
(`agbox token set git HOST`), as `user:token` for HTTP Basic authentication.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

# The proxy's git port in the sandbox (sandbox_proxy.GIT_LISTEN).
GIT_PORT = 3130
_HOST = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")
_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")
_SCP = re.compile(r"^(?:[A-Za-z0-9._-]+@)?([^/:@]+):(?!//)(.+)$")
# The user name a host's repository tokens go with, where it is fixed.
USERS = {
    "bitbucket.org": "x-token-auth",
    "github.com": "x-access-token",
    "gitlab.com": "oauth2",
}
# Where to make a token limited to one repository, by host.
HOW_TO_GET = {
    "bitbucket.org": "Bitbucket: the repository's Repository settings > "
    "Access tokens (permission: Repositories: Write)",
    "github.com": "GitHub: Settings > Developer settings > Fine-grained tokens, "
    "for this repository only (permission: Contents: Read and write)",
    "gitlab.com": "GitLab: the project's Settings > Access tokens (role: "
    "Developer, scopes: read_repository, write_repository)",
}


@dataclass(frozen=True, order=True)
class Repo:
    host: str  # lower case
    path: str  # team/app: no leading or trailing "/", no ".git"

    @property
    def url(self) -> str:
        return f"https://{self.host}/{self.path}.git"

    def matches(self, url: str) -> bool:
        return parse(url) == self

    @property
    def endpoint(self) -> str:
        """Where git in the sandbox sends it: the proxy's git port."""
        return f"http://127.0.0.1:{GIT_PORT}/{self.host}/{self.path}.git"


def parse(url: str) -> Repo | None:
    """The repository a git URL names; None when it isn't one agbox can take:
    HTTPS or SSH, a host name, and a path of two or more plain segments."""
    url = url.strip()
    if url.startswith("https://"):
        rest = url[len("https://") :]
    elif url.startswith("ssh://"):
        rest = url[len("ssh://") :]
    else:
        match = _SCP.match(url)
        if not match:
            return None
        rest = f"{match.group(1)}/{match.group(2)}"
    if any(c in rest for c in "?#\\") or re.search(r"\s", rest):
        return None
    authority, _, path = rest.partition("/")
    host = authority.rsplit("@", 1)[-1].lower()
    if ":" in host or not _HOST.fullmatch(host):
        return None  # a port: not git's usual hosts, left out
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[: -len(".git")]
    segments = path.split("/")
    if len(segments) < 2 or not all(  # noqa: PLR2004
        _SEGMENT.fullmatch(s) and s not in (".", "..") for s in segments
    ):
        return None
    return Repo(host, path)


def token_name(host: str) -> str:
    """The name a host's token is stored under (credentials.store)."""
    return f"git-{host}"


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
    """(name, url) of the folder's git remotes, read from its git config as a
    file: no includes, nothing git would run."""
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
                r"^remote\..*\.url$",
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
        name = key[len("remote.") : -len(".url")]
        if name and url:
            found.append((name, url))
    return found


def rewrites(repos: list[Repo], remote_urls: list[str]) -> list[tuple[str, str]]:
    """(endpoint, url prefix) pairs for git's `url.<endpoint>.insteadOf
    <prefix>`: each repository's usual URLs, ending in `.git`, and the
    folder's own remotes that name it (without `.git`, with a user name).

    git matches a prefix, so `…/team/app` would also take `…/team/app-docs`
    to the git port, which refuses it; the usual spellings therefore end in
    `.git`, and a spelling without it is taken only from the folder's own
    remotes, as written there."""
    pairs: list[tuple[str, str]] = []
    for repo in repos:
        for base in (
            f"https://{repo.host}/{repo.path}",
            f"git@{repo.host}:{repo.path}",
            f"ssh://git@{repo.host}/{repo.path}",
        ):
            pairs.append((repo.endpoint, base + ".git"))
        for url in remote_urls:
            if repo.matches(url) and (repo.endpoint, url) not in pairs:
                pairs.append((repo.endpoint, url))
    return pairs
