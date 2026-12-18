# SPDX-License-Identifier: GPL-3.0-or-later
"""`git.access`: what the folder's git remotes get in the sandbox.

Worked out on this machine at each start, from the remotes in the folder's
git config (read-only in the sandbox) and `git.access`, which names an `auth`
entry for a remote, a repository pattern, or every remote ("*"):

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
from .config import EVERY_REMOTE, Auth, Config, access_pattern
from .errors import ConfigError
from .gitrepos import GIT_PORT, Pattern, Remote, Repo, Ssh


@dataclass(frozen=True)
class TokenRoute:
    """What the proxy's git port passes on, with which token: one repository
    (`under` False) or those under a path."""

    host: str
    path: str
    under: bool
    secret: str  # "user:token"
    # Made for a remote of the folder whose own credential is this token
    # (credential()): the only kind an excluded repository still gets.
    own: bool = False

    @property
    def text(self) -> str:
        """As in AGBOX_GIT_REPOS: host/path, host/path/* or host/*."""
        return Pattern(self.host, self.path, self.under).text

    def endpoint(self, path: str | None = None) -> str:
        base = f"http://127.0.0.1:{GIT_PORT}/{self.host}"
        return f"{base}/{path if path is not None else self.path}"

    @property
    def specificity(self) -> tuple[int, int]:
        """Which route wins for a repository two match, here and in the
        proxy: one repository over the ones under a path, a longer path over
        a shorter one."""
        return (0 if self.under else 1, len(self.path))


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
    # Repositories whose own remote has another credential (an SSH key): the
    # git port gives them a token only from a route `own` to one of their
    # remotes, never from a pattern or a URL entry in git.access.
    excluded: list[Repo] = field(default_factory=list)
    rewrites: list[tuple[str, str]] = field(default_factory=list)  # (to, prefix)
    known_hosts: list[str] = field(default_factory=list)
    # SSH hosts whose key isn't in your known_hosts: ssh in the sandbox
    # refuses them until you connect once on this machine.
    unknown_hosts: list[str] = field(default_factory=list)
    # The SSH keys in use, numbered from 1 in this order (auth names).
    keys: list[str] = field(default_factory=list)
    hosts: list[SshHost] = field(default_factory=list)
    every_host: list[int] = field(default_factory=list)  # keys for "*"
    # What a remote's access can't do, said at start.
    warnings: list[str] = field(default_factory=list)
    # Filled in at the start (cli/sandbox.py): each key in `keys`, read, and
    # the SSH agent that holds the public ones.
    ssh_keys: list[SshKey] = field(default_factory=list)
    agent_socket: Path | None = None


def credential(remote: Remote, access: dict[str, str]) -> str | None:
    """The auth name `git.access` gives a remote: by its name, else the most
    specific pattern its repository matches, else "*"."""
    if remote.name in access and not access_pattern(remote.name):
        return access[remote.name]
    best: tuple[int, str] | None = None
    for key, name in access.items():
        if key == EVERY_REMOTE or not access_pattern(key) or remote.repo is None:
            continue
        found = gitrepos.pattern(key)
        if found is None or not found.matches(remote.repo):
            continue
        rank = len(found.path) * 2 + (0 if found.under else 1)
        if best is None or rank > best[0]:
            best = (rank, name)
    if best is not None:
        return best[1]
    # An added project's remote (PROJECT:REMOTE): its own "*" before the main
    # project's (see config._merge_project).
    project, added, _ = remote.name.partition(":")
    if added and f"{project}:{EVERY_REMOTE}" in access:
        return access[f"{project}:{EVERY_REMOTE}"]
    return access.get(EVERY_REMOTE)


def plan(
    config: Config,
    remotes: list[Remote],
    token_for: Callable[[Auth], str],
    reachable: Callable[[str], bool] = lambda host: True,
    host_keys: Callable[[Ssh], list[str]] = gitrepos.known_host_lines,
    resolve: gitrepos.Resolver | None = None,
) -> Setup:
    """The sandbox's git setup. `token_for` gives an entry's stored token
    (the caller makes sure there is one)."""
    setup = Setup()
    resolve_host = resolve or gitrepos.resolve_ssh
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

    # One route per repository or path, compared as git hosts do
    # (gitrepos.repo_key: App and app.git.git are app). A remote's own
    # credential (its name, or the most specific pattern it matches) replaces
    # a pattern's or a URL entry's. Two remotes of one repository with
    # different tokens stop the start: one route can carry one token.
    routes: dict[tuple[str, str, bool], TokenRoute] = {}
    own_tokens: dict[tuple[str, str], tuple[str, str]] = {}

    def token_route(
        entry: Auth, host: str, path: str, under: bool, own: bool = False
    ) -> TokenRoute:
        key = (host.lower(), gitrepos.repo_key(path), under)
        current = routes.get(key)
        if current is None or (own and not current.own):
            routes[key] = TokenRoute(host, path, under, token_for(entry), own)
        return routes[key]

    # Patterns first: a remote's own rule, written after, is longer and wins.
    for key, name in config.git_access.items():
        if key == EVERY_REMOTE or not access_pattern(key):
            continue
        found = gitrepos.pattern(key)
        if found is None:
            continue
        entry = config.auth[name]
        base = f"{found.path}/" if found.under and found.path else found.path
        if not found.under:
            base += ".git"
        if entry.token:
            route = token_route(entry, found.host, found.path, found.under)
            to = route.endpoint(base)
            rewrite(to, f"https://{found.host}/{base}")
        else:
            ssh = resolve_host(found.host, "git", 0)
            if ssh is None:
                setup.warnings.append(
                    f"git.access: `{key}`: ssh can't resolve the host"
                )
                continue
            alias = ssh_host(ssh, key_number(name))
            # An SCP-style path stays relative to the user's home there.
            rewrite(f"{ssh.user}@{alias}:{base}", f"git@{found.host}:{base}")
            rewrite(
                f"ssh://{ssh.user}@{alias}/{base}", f"ssh://git@{found.host}/{base}"
            )
            host_key(ssh)
            continue
        rewrite(to, f"git@{found.host}:{base}")
        rewrite(to, f"ssh://git@{found.host}/{base}")
    every = config.git_access.get(EVERY_REMOTE)
    if every is not None and config.auth[every].ssh is not None:
        setup.every_host.append(key_number(every))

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
        if (
            given is not None
            and not given.token
            and remote.repo is not None
            and remote.repo not in setup.excluded
        ):
            setup.excluded.append(remote.repo)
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
            route = token_route(
                given, remote.repo.host, remote.repo.path, False, own=True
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
    setup.tokens = sorted(
        routes.values(), key=lambda route: route.specificity, reverse=True
    )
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
