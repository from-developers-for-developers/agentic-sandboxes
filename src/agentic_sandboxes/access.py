# SPDX-License-Identifier: GPL-3.0-or-later
"""`git.access`: what the folder's git remotes get in the sandbox.

Worked out on this machine at each start, from the remotes in the folder's
git config and `git.access`, which names an `auth` entry per remote, by the
remote's name (an added project's as PROJECT:REMOTE):

- a remote with a token goes to the proxy's git port, which adds the token
  to its git requests only;
- a remote with an SSH key gets a host of its own in the sandbox's ssh
  config, with that key alone: two repositories on one host can use two
  deploy keys;
- every SSH remote reaches the host, user and port your ssh config gives it
  (an alias resolved), with the host's key from your known_hosts.

Git's `url.<to>.insteadOf <prefix>` rules send each URL where it belongs;
the remotes keep their URLs.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import gitrepos
from .auth import SshKey
from .config import Auth, Config
from .errors import ConfigError
from .gitrepos import GIT_PORT, Pattern, Remote, Repo, Ssh


@dataclass(frozen=True)
class TokenRoute:
    """What the proxy's git port passes on, with which token: one repository,
    a remote's that git.access gives the token (`under`, the proxy's
    repositories under a path, is never made here)."""

    host: str
    path: str
    under: bool
    secret: str  # "user:token"

    @property
    def text(self) -> str:
        """As in AGBOX_GIT_REPOS: host/path, host/path/* or host/*."""
        return Pattern(self.host, self.path, self.under).text

    def endpoint(self, path: str | None = None) -> str:
        base = f"http://127.0.0.1:{GIT_PORT}/{self.host}"
        return f"{base}/{path if path is not None else self.path}"


@dataclass(frozen=True)
class SshHost:
    """A host of the sandbox's ssh config: `alias` reaches hostname as user,
    with key number `key` alone."""

    alias: str
    hostname: str
    user: str
    port: int
    key: int


@dataclass
class Setup:
    """What the sandbox gets for the folder's remotes."""

    tokens: list[TokenRoute] = field(default_factory=list)
    rewrites: list[tuple[str, str]] = field(default_factory=list)  # (to, prefix)
    known_hosts: list[str] = field(default_factory=list)
    # SSH hosts whose key isn't in your known_hosts: ssh in the sandbox
    # refuses them until you connect once on this machine.
    unknown_hosts: list[str] = field(default_factory=list)
    # The SSH keys in use, numbered from 1 in this order (auth names).
    keys: list[str] = field(default_factory=list)
    hosts: list[SshHost] = field(default_factory=list)
    # What a remote's access can't do, said at start.
    warnings: list[str] = field(default_factory=list)
    # Filled in at the start (cli/sandbox.py): each key in `keys`, read, and
    # the SSH agent that holds the public ones.
    ssh_keys: list[SshKey] = field(default_factory=list)
    agent_socket: Path | None = None


def credential(remote: Remote, access: dict[str, str]) -> str | None:
    """The auth name `git.access` gives a remote, by its name; None: none."""
    return access.get(remote.name)


def plan(
    config: Config,
    remotes: list[Remote],
    token_for: Callable[[Auth], str],
    reachable: Callable[[str], bool] = lambda host: True,
    host_keys: Callable[[Ssh], list[str]] = gitrepos.known_host_lines,
) -> Setup:
    """The sandbox's git setup. `token_for` gives an entry's stored token
    (the caller makes sure there is one)."""
    setup = Setup()
    hosts_seen: set[str] = set()

    def key_number(name: str) -> int:
        if name not in setup.keys:
            setup.keys.append(name)
        return setup.keys.index(name) + 1

    def ssh_host(ssh: Ssh, key: int) -> str:
        for host in setup.hosts:
            if (host.hostname, host.user, host.port, host.key) == (
                ssh.hostname,
                ssh.user,
                ssh.port,
                key,
            ):
                return host.alias
        alias = f"agbox-{len(setup.hosts) + 1}"
        setup.hosts.append(SshHost(alias, ssh.hostname, ssh.user, ssh.port, key))
        return alias

    def host_key(ssh: Ssh) -> None:
        name = ssh.known_hosts_name
        if name in hosts_seen or not reachable(ssh.hostname):
            return
        hosts_seen.add(name)
        lines = host_keys(ssh)
        setup.known_hosts += [x for x in lines if x not in setup.known_hosts]
        if not lines:
            setup.unknown_hosts.append(name)

    def rewrite(to: str, prefix: str) -> None:
        if (to, prefix) not in setup.rewrites:
            setup.rewrites.append((to, prefix))

    # One route per repository, compared as git hosts do
    # (gitrepos.repo_key: App and app.git.git are app). Two remotes of one
    # repository with different tokens stop the start: one route can carry
    # one token.
    routes: dict[tuple[str, str], TokenRoute] = {}
    own_tokens: dict[tuple[str, str], tuple[str, str]] = {}

    for remote in remotes:
        chosen = credential(remote, config.git_access)
        given = config.auth.get(chosen) if chosen else None
        ssh = remote.ssh
        if remote.secret:
            # A password or token in its URL: never copied into the sandbox's
            # git config, nor shown (remote.url has it masked).
            setup.warnings.append(
                f"remote {remote.name}: its URL holds a password or token; agbox "
                "leaves it alone. Better: remove it (git remote set-url) and give "
                "the remote a credential in git.access"
            )
            continue
        if given is not None and (remote.ssh is not None or given.token):
            _warn_siblings(setup, remote)
        if given is not None and given.token:
            if remote.repo is None:
                setup.warnings.append(
                    f"remote {remote.name}: {remote.url} is not a URL agbox can "
                    "send a token with"
                )
                continue
            repo_key = (remote.repo.host.lower(), gitrepos.repo_key(remote.repo.path))
            other = own_tokens.setdefault(repo_key, (remote.name, chosen or ""))
            if other[1] != chosen:
                raise ConfigError(
                    f"git.access: remotes {other[0]} and {remote.name} are the same "
                    f"repository ({remote.repo.host}/{remote.repo.path}) but get "
                    f"different tokens ({other[1]}, {chosen}); one route carries "
                    "one token: give both the same credential, or one of them an "
                    "SSH key"
                )
            route = routes.setdefault(
                repo_key,
                TokenRoute(remote.repo.host, remote.repo.path, False, token_for(given)),
            )
            to = route.endpoint(remote.repo.path + ".git")
            for prefix in [*_usual_spellings(remote.repo), remote.url]:
                rewrite(to, prefix)
            continue
        if ssh is None:
            if given is not None and remote.url.startswith("https://"):
                setup.warnings.append(
                    f"remote {remote.name}: an SSH key needs an SSH URL; on this "
                    f"machine: git remote set-url {remote.name} "
                    f"git@{remote.repo.host if remote.repo else 'HOST'}:"
                    f"{remote.repo.path if remote.repo else 'PATH'}.git"
                )
            continue
        if given is not None:
            alias = ssh_host(ssh, key_number(given.name))
            to = (
                f"{ssh.user}@{alias}:{remote.path}"
                if remote.scp
                else f"ssh://{ssh.user}@{alias}/{remote.path}"
            )
            rewrite(to, remote.url)
        elif gitrepos.differs(remote.url, ssh):
            _warn_siblings(setup, remote)
            rewrite(ssh.url(remote.path, remote.scp), remote.url)
        host_key(ssh)
    setup.tokens = list(routes.values())
    return setup


def _warn_siblings(setup: Setup, remote: Remote) -> None:
    if remote.catches_siblings:
        setup.warnings.append(
            f"remote {remote.name}: its URL has no .git, so git would also send "
            "repositories whose name starts the same there; on this machine: "
            f"git remote set-url {remote.name} {remote.url.rstrip('/')}.git"
        )


def _usual_spellings(repo: Repo) -> list[str]:
    """A repository's usual URLs, each ending in `.git`: git matches a
    prefix, so `…/team/app` would also take `…/team/app-docs`."""
    return [
        f"https://{repo.host}/{repo.path}.git",
        f"git@{repo.host}:{repo.path}.git",
        f"ssh://git@{repo.host}/{repo.path}.git",
    ]


def used(config: Config) -> list[Auth]:
    """The `auth` entries `git.access` uses, once each, in order."""
    names: list[str] = []
    for name in config.git_access.values():
        if name not in names:
            names.append(name)
    return [config.auth[name] for name in names]
