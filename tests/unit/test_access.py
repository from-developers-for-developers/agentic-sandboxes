# SPDX-License-Identifier: GPL-3.0-or-later
"""git.access: what the folder's remotes get in the sandbox."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from agentic_sandboxes import access, gitrepos
from agentic_sandboxes import config as cfg
from agentic_sandboxes.gitrepos import Repo
from tests.helpers import project

APP = Repo("bitbucket.org", "team/app")


def resolver(host: str, user: str, port: int) -> str | None:
    return {
        "work-git": "git.example.com",
        "github.com": "github.com",
        "git.example.com": "git.example.com",
        "ssh.github.com": "ssh.github.com",
    }.get(host)


def remote(name: str, url: str) -> gitrepos.Remote:
    return gitrepos.remote(name, url, resolver)


def config_with(
    tmp_path: Path, auth: dict[str, dict[str, str]], access_: dict[str, str]
) -> cfg.Config:
    root = (tmp_path / "app").resolve()
    root.mkdir()
    cfg.create(root, "claude", auth=auth, access=access_)
    return cfg.load(root)


def plan(config: cfg.Config, remotes: list[gitrepos.Remote]) -> access.Setup:
    return access.plan(
        config, remotes, lambda entry: f"x-token-auth:token-of-{entry.name}"
    )


TOKENS = {"deploy": {"token": "stored"}, "other": {"token": "stored"}}


def test_a_remote_with_a_token_goes_to_the_git_port(tmp_path: Path) -> None:
    config = config_with(tmp_path, {"bb": {"token": "stored"}}, {"bb": "bb"})
    bb = remote("bb", "https://someone@bitbucket.org/team/app.git")
    origin = remote("origin", "https://github.com/me/app.git")
    setup = plan(config, [bb, origin])
    assert [r.text for r in setup.tokens] == ["bitbucket.org/team/app"]
    assert setup.tokens[0].secret == "x-token-auth:token-of-bb"
    endpoint = "http://127.0.0.1:3130/bitbucket.org/team/app.git"
    assert (endpoint, bb.url) in setup.rewrites
    assert (endpoint, "git@bitbucket.org:team/app.git") in setup.rewrites
    assert not any("github" in prefix for _, prefix in setup.rewrites)


@pytest.mark.parametrize(
    ("url", "repository"),
    [
        ("git@github.com:me/app.git", "github.com/me/app"),
        ("ssh://git@github.com/me/app.git", "github.com/me/app"),
        ("ssh://git@github.com:22/Me/App", "github.com/Me/App"),
        ("git@work-git:team/app.git", "git.example.com/team/app"),
        ("ssh://git@ssh.github.com:443/me/app.git", "github.com/me/app"),
    ],
)
def test_an_ssh_remote_with_a_token_goes_to_the_git_port_over_https(
    tmp_path: Path, url: str, repository: str
) -> None:
    config = config_with(tmp_path, TOKENS, {"origin": "deploy"})
    origin = remote("origin", url)
    setup = plan(config, [origin])
    assert [r.text for r in setup.tokens] == [repository]
    host, _, path = repository.partition("/")
    assert (
        f"http://127.0.0.1:3130/{host}/{path}.git",
        url,
    ) in setup.rewrites
    assert setup.warnings == [] or "no .git" in setup.warnings[0]
    # The proxy's git port takes what git sends there, as for HTTPS.
    assert _proxy_route(setup, f"/{host}/{path.lower()}.git/info/refs") == (
        host,
        "Authorization: x-token-auth:token-of-deploy",
    )
    assert _proxy_route(setup, f"/{host}/{path}-docs.git/info/refs") is None


def test_an_ssh_remote_without_a_token_goes_to_its_https_address(
    tmp_path: Path,
) -> None:
    config = config_with(tmp_path, {}, {})
    work = remote("work", "git@work-git:team/app.git")
    bare = remote("bare", "ssh://git@github.com/me/lib")
    setup = plan(config, [work, bare])
    assert setup.tokens == []
    assert setup.rewrites == [
        ("https://git.example.com/team/app.git", work.url),
        ("https://github.com/me/lib", bare.url),
    ]


def test_an_https_remote_without_a_token_is_left_alone(tmp_path: Path) -> None:
    config = config_with(tmp_path, {}, {})
    setup = plan(config, [remote("origin", "https://github.com/me/app.git")])
    assert setup.rewrites == [] and setup.warnings == []


def test_an_ssh_remote_agbox_cant_name_says_what_to_do(tmp_path: Path) -> None:
    config = config_with(tmp_path, {}, {})
    unknown = remote("odd", "git@nowhere-alias:app.git")
    setup = plan(config, [unknown])
    assert setup.rewrites == []
    assert "git remote set-url odd https://HOST/PATH.git" in setup.warnings[0]


@pytest.mark.parametrize(
    "url",
    [
        "ssh://git@git.example.com:7999/proj/app.git",
        "ssh://git@github.com:2222/me/app.git",
        "ssh://git@github.com:443/me/app.git",
    ],
)
def test_an_ssh_remote_with_a_port_gets_no_token(tmp_path: Path, url: str) -> None:
    # Its HTTPS address can't be told (Bitbucket Server serves it under
    # /scm/...): a token for it is refused, with what to do.
    config = config_with(tmp_path, TOKENS, {"origin": "deploy"})
    origin = remote("origin", url)
    assert origin.repo is None
    with pytest.raises(cfg.ConfigError, match="SSH address with a port") as caught:
        plan(config, [origin])
    assert "git remote set-url origin https://HOST/PATH.git" in str(caught.value)
    # Without one it is left as it is (git over SSH doesn't leave the
    # sandbox), and said.
    (tmp_path / "plain").mkdir()
    setup = plan(config_with(tmp_path / "plain", {}, {}), [origin])
    assert setup.rewrites == [] and setup.tokens == []
    assert "SSH address with a port" in setup.warnings[0]


def test_a_token_remote_s_rule_wins_over_a_plain_one(tmp_path: Path) -> None:
    # Two remotes of one repository, one with a token: the same SSH URL gets
    # one rule, the git port's.
    config = config_with(tmp_path, TOKENS, {"origin": "deploy"})
    mirror = remote("mirror", "git@github.com:me/app.git")
    origin = remote("origin", "https://github.com/me/app.git")
    setup = plan(config, [mirror, origin])
    prefixes = [prefix for _, prefix in setup.rewrites]
    assert len(prefixes) == len(set(prefixes))
    assert (
        "http://127.0.0.1:3130/github.com/me/app.git",
        "git@github.com:me/app.git",
    ) in setup.rewrites


def test_a_credential_goes_to_the_remotes_named_alone(tmp_path: Path) -> None:
    config = config_with(
        tmp_path, {**TOKENS, "tok": {"token": "stored"}}, {"origin": "tok"}
    )
    origin = remote("origin", "https://github.com/me/app.git")
    docs = remote("docs", "https://github.com/me/docs.git")
    lone = remote("lone", "git@github.com:you/x.git")
    assert access.credential(origin, config.git_access) == "tok"
    assert access.credential(docs, config.git_access) is None
    assert access.credential(lone, config.git_access) is None
    setup = plan(config, [origin, docs, lone])
    assert [r.text for r in setup.tokens] == ["github.com/me/app"]
    assert ("https://github.com/you/x.git", lone.url) in setup.rewrites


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
    # The remote is SSH: git in the sandbox still goes over HTTPS.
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


@pytest.mark.parametrize(
    ("written", "url", "expected"),
    [
        (
            "git@github.com:me/app.git",
            "git@github.com:me/app.git",
            "https://github.com/me/app.git",
        ),
        ("git@github.com:me/app", "git@github.com:me/app", "https://github.com/me/app"),
        # git rewrites by prefix: a sibling reaches its own address.
        (
            "git@github.com:me/app",
            "git@github.com:me/app-docs",
            "https://github.com/me/app-docs",
        ),
    ],
)
def test_git_sends_an_ssh_remote_over_https(
    tmp_path: Path, written: str, url: str, expected: str
) -> None:
    config = config_with(tmp_path, {}, {})
    setup = plan(config, [remote("origin", written)])
    assert rewritten(tmp_path, setup.rewrites, url) == expected


def test_the_used_entries_in_order(tmp_path: Path) -> None:
    config = config_with(
        tmp_path, TOKENS, {"origin": "other", "docs": "deploy", "x": "other"}
    )
    assert [e.name for e in access.used(config)] == ["other", "deploy"]


def test_an_unused_project_has_no_setup(tmp_path: Path) -> None:
    config = cfg.load(project(tmp_path))
    assert plan(config, []) == access.Setup()


def test_a_url_with_a_password_is_left_alone(tmp_path: Path) -> None:
    config = config_with(tmp_path, {"bb": {"token": "stored"}}, {"bb": "bb"})
    bb = remote("bb", "https://me:hunter2-fake@bitbucket.org/team/app.git")
    setup = plan(config, [bb])
    assert setup.rewrites == []
    assert setup.tokens == []
    assert any("holds a password" in w for w in setup.warnings)
    assert not any("hunter2" in w for w in setup.warnings)


def test_a_remote_without_git_suffix_is_warned_about(tmp_path: Path) -> None:
    config = config_with(tmp_path, TOKENS, {"origin": "deploy", "plain": "deploy"})
    origin = remote("origin", "git@github.com:team/app")
    setup = plan(config, [origin])
    assert any(
        "git remote set-url origin git@github.com:team/app.git" in w
        for w in setup.warnings
    )
    plain = remote("plain", "git@github.com:team/app.git")
    assert plan(config, [plain]).warnings == []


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
        repos = tuple((r.host, r.path) for r in setup.tokens)
        tokens = {(r.host, r.path): r.secret for r in setup.tokens}

        def log_blocked(self, what: str) -> None:
            pass

        def reply(self, code: int, text: str) -> None:
            pass

    return Handler.__new__(Handler).route("GET", path)


def test_a_second_remote_of_the_repository_keeps_its_own_token(
    tmp_path: Path,
) -> None:
    # origin, an SSH remote of another repository, and upstream, over HTTPS,
    # each get their own token.
    config = config_with(
        tmp_path,
        {**TOKENS, "tok": {"token": "stored"}},
        {"origin": "deploy", "upstream": "tok"},
    )
    origin = remote("origin", "git@github.com:team/lib.git")
    upstream = remote("upstream", "https://github.com/team/app.git")
    setup = plan(config, [origin, upstream])
    assert access.credential(upstream, config.git_access) == "tok"
    assert _proxy_route(setup, "/github.com/team/app.git/info/refs") == (
        "github.com",
        "Authorization: x-token-auth:token-of-tok",
    )
    assert _proxy_route(setup, "/github.com/team/Lib/info/refs") == (
        "github.com",
        "Authorization: x-token-auth:token-of-deploy",
    )
    assert _proxy_route(setup, "/github.com/team/other.git/info/refs") is None


@pytest.mark.parametrize(
    "url", ["https://github.com/team/App.git", "https://github.com/team/app.git.git"]
)
def test_a_remote_gets_its_own_token_in_any_spelling(tmp_path: Path, url: str) -> None:
    config = config_with(
        tmp_path,
        {"a": {"token": "stored"}},
        {"origin": "a"},
    )
    origin = remote("origin", url)
    setup = plan(config, [origin])
    assert access.credential(origin, config.git_access) == "a"
    # One route for the repository, however it is spelled.
    assert len(setup.tokens) == 1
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
    assert "same token" in message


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
