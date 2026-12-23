# SPDX-License-Identifier: GPL-3.0-or-later
"""`git.access`: what the folder's git remotes get in the sandbox.

Worked out on this machine at each start, from the remotes in the folder's
git config and `git.access`, which names a token of `auth` per remote, by the
remote's name (an added project's as PROJECT:REMOTE). Every remote is
reached over HTTPS, an SSH one too (`git@host:team/app.git` is
https://host/team/app.git):

- a remote with a token goes to the proxy's git port, which adds the token
  to its git requests only;
- any other goes to its repository's HTTPS address, with no credential.

Git's `url.<to>.insteadOf <prefix>` rules send each URL where it belongs;
the remotes keep their URLs.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from . import gitrepos
from .config import Auth, Config
from .errors import ConfigError
from .gitrepos import GIT_PORT, Pattern, Remote, Repo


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


@dataclass
class Setup:
    """What the sandbox gets for the folder's remotes."""

    tokens: list[TokenRoute] = field(default_factory=list)
    rewrites: list[tuple[str, str]] = field(default_factory=list)  # (to, prefix)
    # What a remote's access can't do, said at start.
    warnings: list[str] = field(default_factory=list)


def credential(remote: Remote, access: dict[str, str]) -> str | None:
    """The auth name `git.access` gives a remote, by its name; None: none."""
    return access.get(remote.name)


def plan(
    config: Config,
    remotes: list[Remote],
    token_for: Callable[[Auth], str],
) -> Setup:
    """The sandbox's git setup. `token_for` gives an entry's token (the caller
    makes sure there is one)."""
    setup = Setup()
    taken: set[str] = set()

    def rewrite(to: str, prefix: str) -> None:
        # One rule per prefix, a token's first: git would pick either.
        if prefix not in taken:
            taken.add(prefix)
            setup.rewrites.append((to, prefix))

    # One route per repository, compared as git hosts do
    # (gitrepos.repo_key: App and app.git.git are app). Two remotes of one
    # repository with different tokens stop the start: one route can carry
    # one token.
    routes: dict[tuple[str, str], TokenRoute] = {}
    own_tokens: dict[tuple[str, str], tuple[str, str]] = {}
    plain: list[Remote] = []

    for remote in remotes:
        chosen = credential(remote, config.git_access)
        given = config.auth.get(chosen) if chosen else None
        if remote.secret:
            # A password or token in its URL: never copied into the sandbox's
            # git config, nor shown (remote.url has it masked).
            setup.warnings.append(
                f"remote {remote.name}: its URL holds a password or token; agbox "
                "leaves it alone. Better: remove it (git remote set-url) and give "
                "the remote a token in git.access"
            )
            continue
        if given is None:
            plain.append(remote)
            continue
        _warn_siblings(setup, remote)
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
                "one token: give both the same token"
            )
        route = routes.setdefault(
            repo_key,
            TokenRoute(remote.repo.host, remote.repo.path, False, token_for(given)),
        )
        to = route.endpoint(remote.repo.path + ".git")
        for prefix in [*_usual_spellings(remote.repo), remote.url]:
            rewrite(to, prefix)
    for remote in plain:
        if not remote.ssh:
            continue
        if remote.repo is None:
            setup.warnings.append(
                f"remote {remote.name}: {remote.url} is an SSH address agbox can't "
                "reach over HTTPS, and git over SSH doesn't leave the sandbox; on "
                f"this machine: git remote set-url {remote.name} "
                "https://HOST/PATH.git"
            )
            continue
        rewrite(_https(remote, remote.repo), remote.url)
    setup.tokens = list(routes.values())
    return setup


def _https(remote: Remote, repo: Repo) -> str:
    """An SSH remote's HTTPS address, ending as its URL does (with `.git` or
    without), so that git's prefix rewrite sends a sibling repository
    (`app` takes `app-docs`) to its own address."""
    end = ".git" if remote.url.rstrip("/").endswith(".git") else ""
    return f"https://{repo.host}/{repo.path}{end}"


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
