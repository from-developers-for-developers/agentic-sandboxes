# SPDX-License-Identifier: GPL-3.0-or-later
"""git.access: what the folder's remotes get in the sandbox."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import access, gitrepos
from agentic_sandboxes import config as cfg
from agentic_sandboxes.gitrepos import Repo, Ssh
from tests.helpers import project, public_key

APP = Repo("bitbucket.org", "team/app")
WORK = Ssh("git", "git.example.com", 22, ("~/.ssh/known_hosts",))
GITHUB = Ssh("git", "github.com", 22)


def resolver(host: str, user: str, port: int) -> Ssh | None:
    return {"work-git": WORK, "github.com": GITHUB, "git.example.com": WORK}.get(host)


def remote(name: str, url: str) -> gitrepos.Remote:
    return gitrepos.remote(name, url, resolver)


def config_with(
    tmp_path: Path, auth: dict[str, dict[str, str]], access_: dict[str, str]
) -> cfg.Config:
    root = (tmp_path / "app").resolve()
    root.mkdir()
    cfg.create(root, "claude", auth=auth, access=access_)
    return cfg.load(root)


def plan(
    config: cfg.Config, remotes: list[gitrepos.Remote], **kwargs: object
) -> access.Setup:
    defaults: dict[str, object] = {
        "host_keys": lambda ssh: [f"{ssh.hostname} {public_key(b'h')}"],
        "resolve": resolver,
    }
    return access.plan(
        config,
        remotes,
        lambda entry: f"x-token-auth:token-of-{entry.name}",
        **{**defaults, **kwargs},  # type: ignore[arg-type]
    )


KEYS = {"deploy": {"ssh": public_key(b"d")}, "other": {"ssh": public_key(b"o")}}


def test_a_remote_with_a_token_goes_to_the_git_port(tmp_path: Path) -> None:
    config = config_with(tmp_path, {"bb": {"token": "stored"}}, {"bb": "bb"})
    bb = remote("bb", "https://someone@bitbucket.org/team/app.git")
    origin = remote("origin", "git@github.com:me/app.git")
    setup = plan(config, [bb, origin])
    assert [r.text for r in setup.tokens] == ["bitbucket.org/team/app"]
    assert setup.tokens[0].secret == "x-token-auth:token-of-bb"
    endpoint = "http://127.0.0.1:3130/bitbucket.org/team/app.git"
    assert (endpoint, bb.url) in setup.rewrites
    assert (endpoint, "git@bitbucket.org:team/app.git") in setup.rewrites
    assert not any("github" in prefix for _, prefix in setup.rewrites)
    assert setup.keys == []  # origin has no access: no key


def test_each_ssh_remote_gets_its_own_host_and_key(tmp_path: Path) -> None:
    config = config_with(tmp_path, KEYS, {"origin": "deploy", "docs": "other"})
    origin = remote("origin", "git@github.com:me/app.git")
    docs = remote("docs", "git@github.com:me/docs.git")
    setup = plan(config, [origin, docs])
    assert setup.keys == ["deploy", "other"]
    assert [(h.alias, h.hostname, h.key) for h in setup.hosts] == [
        ("agbox-1", "github.com", 1),
        ("agbox-2", "github.com", 2),
    ]
    assert ("git@agbox-1:me/app.git", origin.url) in setup.rewrites
    assert ("git@agbox-2:me/docs.git", docs.url) in setup.rewrites
    assert setup.known_hosts == [f"github.com {public_key(b'h')}"]  # once


def test_an_alias_reaches_its_host_with_the_key(tmp_path: Path) -> None:
    config = config_with(tmp_path, KEYS, {"work": "deploy"})
    work = remote("work", "git@work-git:team/app.git")
    setup = plan(config, [work])
    assert setup.hosts[0].hostname == "git.example.com"
    assert setup.rewrites == [("git@agbox-1:team/app.git", work.url)]


def test_an_alias_without_access_is_still_written_out(tmp_path: Path) -> None:
    config = config_with(tmp_path, {}, {})
    work = remote("work", "git@work-git:team/app.git")
    setup = plan(config, [work], host_keys=lambda ssh: [])
    assert setup.rewrites == [("git@git.example.com:team/app.git", work.url)]
    assert setup.unknown_hosts == ["git.example.com"]


def test_host_keys_only_for_hosts_the_sandbox_may_reach(tmp_path: Path) -> None:
    config = config_with(tmp_path, KEYS, {"origin": "deploy"})
    keys = mock.Mock(return_value=["k"])
    setup = plan(
        config,
        [remote("origin", "git@github.com:me/app.git")],
        reachable=lambda host: False,
        host_keys=keys,
    )
    keys.assert_not_called()
    assert setup.known_hosts == []


def test_every_remote_and_patterns(tmp_path: Path) -> None:
    config = config_with(
        tmp_path,
        {**KEYS, "bb": {"token": "stored"}},
        {"*": "deploy", "bitbucket.org/team/*": "bb"},
    )
    origin = remote("origin", "git@github.com:me/app.git")
    bb = remote("bb", "git@bitbucket.org:team/app.git")
    setup = plan(config, [origin, bb])
    assert setup.every_host == [1]  # "*": an SSH key for every host
    assert ("git@agbox-1:me/app.git", origin.url) in setup.rewrites
    texts = [r.text for r in setup.tokens]
    assert "bitbucket.org/team/*" in texts
    under = "http://127.0.0.1:3130/bitbucket.org/team/"
    assert (under, "git@bitbucket.org:team/") in setup.rewrites
    assert (under, "https://bitbucket.org/team/") in setup.rewrites


def test_an_https_remote_with_a_key_says_what_to_do(tmp_path: Path) -> None:
    config = config_with(tmp_path, KEYS, {"origin": "deploy"})
    setup = plan(config, [remote("origin", "https://github.com/me/app.git")])
    assert setup.rewrites == []
    assert "git remote set-url origin git@github.com:me/app.git" in setup.warnings[0]


def test_a_remotes_own_name_wins_over_patterns(tmp_path: Path) -> None:
    access_ = {"*": "deploy", "github.com/me/*": "other", "origin": "deploy"}
    origin = remote("origin", "git@github.com:me/app.git")
    docs = remote("docs", "git@github.com:me/docs.git")
    lone = remote("lone", "git@github.com:you/x.git")
    assert access.credential(origin, access_) == "deploy"
    assert access.credential(docs, access_) == "other"
    assert access.credential(lone, access_) == "deploy"


# ---- what git does with the rewrites


def rewritten(tmp_path: Path, pairs: list[tuple[str, str]], url: str) -> str:
    """The URL git uses for `url` with these rewrites."""
    config = tmp_path / "gitconfig"
    config.write_text(
        "".join(f'[url "{e}"]\n\tinsteadOf = {p}\n' for e, p in pairs),
        encoding="utf-8",
    )
    result = subprocess.run(
        ["git", "ls-remote", "--get-url", url],
        capture_output=True,
        text=True,
        check=True,
        cwd=tmp_path,
        env={
            "GIT_CONFIG_GLOBAL": str(config),
            "GIT_CONFIG_NOSYSTEM": "1",
            "HOME": str(tmp_path),
        },
    )
    return result.stdout.strip()


def token_setup(tmp_path: Path, url: str) -> access.Setup:
    config = config_with(tmp_path, {"bb": {"token": "stored"}}, {"bb": "bb"})
    return plan(config, [remote("bb", url)])


@pytest.mark.parametrize(
    "url",
    [
        "https://bitbucket.org/team/app.git",
        "git@bitbucket.org:team/app.git",
        "ssh://git@bitbucket.org/team/app.git",
        "git@bitbucket.org:team/app",  # the folder's own remote
    ],
)
def test_the_repositorys_urls_go_to_the_git_port(tmp_path: Path, url: str) -> None:
    setup = token_setup(tmp_path, "git@bitbucket.org:team/app")
    assert (
        rewritten(tmp_path, setup.rewrites, url)
        == "http://127.0.0.1:3130/bitbucket.org/team/app.git"
    )


@pytest.mark.parametrize(
    "url",
    [
        "https://bitbucket.org/team/app-docs.git",
        "git@bitbucket.org:team/application.git",
        "ssh://git@bitbucket.org/team/app2.git",
    ],
)
def test_repositories_whose_names_start_alike_are_left_alone(
    tmp_path: Path, url: str
) -> None:
    setup = token_setup(tmp_path, "https://bitbucket.org/team/app.git")
    assert rewritten(tmp_path, setup.rewrites, url) == url


def test_the_used_entries_in_order(tmp_path: Path) -> None:
    config = config_with(
        tmp_path, KEYS, {"origin": "other", "docs": "deploy", "x": "other"}
    )
    assert [e.name for e in access.used(config)] == ["other", "deploy"]


def test_an_unused_project_has_no_setup(tmp_path: Path) -> None:
    config = cfg.load(project(tmp_path))
    assert plan(config, []) == access.Setup()


def test_the_most_specific_token_wins_in_plan_and_proxy(tmp_path: Path) -> None:
    from agentic_sandboxes import sandbox_proxy

    config = config_with(
        tmp_path,
        {"wide": {"token": "stored"}, "narrow": {"token": "stored"}},
        {"github.com/*": "wide", "github.com/team/*": "wide", "origin": "narrow"},
    )
    origin = remote("origin", "https://github.com/team/app.git")
    assert access.credential(origin, config.git_access) == "narrow"
    setup = plan(config, [origin])
    # One repository first, then the longer path: the order the proxy reads.
    assert [r.text for r in setup.tokens] == [
        "github.com/team/app",
        "github.com/team/*",
        "github.com/*",
    ]

    class Handler(sandbox_proxy.GitHandler):
        repos = tuple(reversed([(r.host, r.path, r.under) for r in setup.tokens]))
        tokens = {(r.host, r.path, r.under): r.secret for r in setup.tokens}

    handler = Handler.__new__(Handler)
    assert handler.route("GET", "/github.com/team/app.git/info/refs") == (
        "github.com",
        "Authorization: x-token-auth:token-of-narrow",
    )
    assert handler.route("GET", "/github.com/team/x.git/info/refs") == (
        "github.com",
        "Authorization: x-token-auth:token-of-wide",
    )


def test_ssh_paths_keep_their_form(tmp_path: Path) -> None:
    config = config_with(tmp_path, KEYS, {"scp": "deploy", "abs": "other"})
    scp = remote("scp", "git@git.example.com:projects/app.git")
    absolute = remote("abs", "ssh://git@git.example.com/srv/git/app.git")
    setup = plan(config, [scp, absolute])
    # SCP-style: relative to the user's home there; ssh://: absolute.
    assert ("git@agbox-1:projects/app.git", scp.url) in setup.rewrites
    assert ("ssh://git@agbox-2/srv/git/app.git", absolute.url) in setup.rewrites


def test_an_aliased_scp_remote_on_another_port_keeps_its_home_path() -> None:
    ssh = Ssh("git", "git.example.com", 2222)
    assert ssh.url("projects/app.git", scp=True) == (
        "ssh://git@git.example.com:2222/~/projects/app.git"
    )
    assert (
        ssh.url("projects/app.git") == "ssh://git@git.example.com:2222/projects/app.git"
    )
    assert (
        Ssh("git", "h.example", 22).url("a/b.git", scp=True) == "git@h.example:a/b.git"
    )


def test_a_url_with_a_password_is_left_alone(tmp_path: Path) -> None:
    config = config_with(tmp_path, {"bb": {"token": "stored"}}, {"bb": "bb"})
    bb = remote("bb", "https://me:hunter2-fake@bitbucket.org/team/app.git")
    setup = plan(config, [bb])
    assert setup.rewrites == []
    assert setup.tokens == []
    assert any("holds a password" in w for w in setup.warnings)
    assert not any("hunter2" in w for w in setup.warnings)


def test_a_remote_without_git_suffix_is_warned_about(tmp_path: Path) -> None:
    config = config_with(tmp_path, KEYS, {"origin": "deploy"})
    origin = remote("origin", "git@github.com:team/app")
    setup = plan(config, [origin])
    assert any(
        "git remote set-url origin git@github.com:team/app.git" in w
        for w in setup.warnings
    )
    plain = remote("plain", "git@github.com:team/app.git")
    assert plan(config, [plain]).warnings == []


def test_a_remote_with_an_ssh_key_gets_no_token_from_a_pattern(tmp_path: Path) -> None:
    # origin's own credential is a key: the proxy must not add the pattern's
    # token to its repository, as git.access says (access.credential).
    config = config_with(
        tmp_path,
        {**KEYS, "tok": {"token": "stored"}},
        {"github.com/me/*": "tok", "origin": "deploy"},
    )
    origin = remote("origin", "git@github.com:me/app.git")
    setup = plan(config, [origin])
    assert access.credential(origin, config.git_access) == "deploy"
    assert [route.text for route in setup.tokens] == ["github.com/me/*"]
    assert setup.excluded == [Repo("github.com", "me/app")]


def test_a_remote_whose_url_holds_a_secret_gets_nothing(tmp_path: Path) -> None:
    token = "t" * 40
    config = config_with(tmp_path, {"tok": {"token": "stored"}}, {"origin": "tok"})
    origin = remote("origin", f"https://{token}@example.com/team/app.git")
    setup = plan(config, [origin])
    assert origin.secret
    assert setup.tokens == [] and setup.rewrites == []
    assert not any(token in w for w in setup.warnings)


def _proxy_route(setup: access.Setup, path: str) -> tuple[str, str] | None:
    """What the proxy's git port does with `path`, given this plan as the
    environment would carry it."""
    from agentic_sandboxes import sandbox_proxy

    class Handler(sandbox_proxy.GitHandler):
        repos = tuple((r.host, r.path, r.under) for r in setup.tokens)
        tokens = {(r.host, r.path, r.under): r.secret for r in setup.tokens}
        excluded = frozenset(
            (r.host.lower(), sandbox_proxy.repo_key(r.path)) for r in setup.excluded
        )
        own = frozenset((r.host, r.path, r.under) for r in setup.tokens if r.own)

        def log_blocked(self, what: str) -> None:
            pass

        def reply(self, code: int, text: str) -> None:
            pass

    return Handler.__new__(Handler).route("GET", path)


def test_a_url_entry_gives_a_repository_with_an_ssh_remote_no_token(
    tmp_path: Path,
) -> None:
    # origin's own credential is a key; a URL entry for the same repository
    # is no remote's own route, so the git port refuses it (the pins show
    # origin getting the key, nothing about the token).
    config = config_with(
        tmp_path,
        {**KEYS, "tok": {"token": "stored"}},
        {"origin": "deploy", "github.com/team/app": "tok"},
    )
    origin = remote("origin", "git@github.com:team/app.git")
    setup = plan(config, [origin])
    assert access.credential(origin, config.git_access) == "deploy"
    assert _proxy_route(setup, "/github.com/team/app.git/info/refs") is None
    assert _proxy_route(setup, "/github.com/Team/App.git.git/info/refs") is None


def test_a_second_remote_of_the_repository_keeps_its_own_token(
    tmp_path: Path,
) -> None:
    # upstream, the same repository over HTTPS, gets the pattern's token as
    # its own credential: allowed, and visible in the pins as upstream's.
    config = config_with(
        tmp_path,
        {**KEYS, "tok": {"token": "stored"}},
        {"origin": "deploy", "github.com/team/*": "tok"},
    )
    origin = remote("origin", "git@github.com:team/app.git")
    upstream = remote("upstream", "https://github.com/team/app.git")
    setup = plan(config, [origin, upstream])
    assert access.credential(upstream, config.git_access) == "tok"
    assert _proxy_route(setup, "/github.com/team/app.git/info/refs") == (
        "github.com",
        "Authorization: x-token-auth:token-of-tok",
    )


@pytest.mark.parametrize(
    "url", ["https://github.com/team/App.git", "https://github.com/team/app.git.git"]
)
def test_a_remote_gets_its_own_token_in_any_spelling(tmp_path: Path, url: str) -> None:
    config = config_with(
        tmp_path,
        {"a": {"token": "stored"}, "b": {"token": "stored"}},
        {"origin": "a", "github.com/team/app": "b"},
    )
    origin = remote("origin", url)
    setup = plan(config, [origin])
    assert access.credential(origin, config.git_access) == "a"
    # One route for the repository, however it is spelled: the remote's own.
    assert len([r for r in setup.tokens if not r.under]) == 1
    for path in ("team/app.git", "team/App.git", "team/app.git.git"):
        assert _proxy_route(setup, f"/github.com/{path}/info/refs") == (
            "github.com",
            "Authorization: x-token-auth:token-of-a",
        )


def test_two_remotes_of_one_repository_with_different_tokens_stop(
    tmp_path: Path,
) -> None:
    config = config_with(
        tmp_path,
        {"ta": {"token": "stored"}, "tb": {"token": "stored"}},
        {"origin": "ta", "fork": "tb"},
    )
    origin = remote("origin", "https://github.com/me/app.git")
    fork = remote("fork", "https://github.com/Me/App")
    with pytest.raises(cfg.ConfigError) as error:
        plan(config, [origin, fork])
    message = str(error.value)
    assert "origin and fork" in message
    assert "(ta, tb)" in message
    assert "same credential" in message


def test_two_remotes_of_one_repository_with_one_token_go(tmp_path: Path) -> None:
    config = config_with(
        tmp_path, {"ta": {"token": "stored"}}, {"origin": "ta", "fork": "ta"}
    )
    setup = plan(
        config,
        [
            remote("origin", "https://github.com/me/app.git"),
            remote("fork", "https://github.com/Me/App"),
        ],
    )
    assert [r.secret for r in setup.tokens] == ["x-token-auth:token-of-ta"]
