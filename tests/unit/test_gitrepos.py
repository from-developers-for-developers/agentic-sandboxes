# SPDX-License-Identifier: GPL-3.0-or-later
"""The folder's git remotes: URLs, SSH aliases, host keys, tokens and rewrites."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import gitrepos
from agentic_sandboxes.gitrepos import Repo, Ssh
from tests.helpers import public_key

APP = Repo("bitbucket.org", "team/app")


@pytest.mark.parametrize(
    "url",
    [
        "https://bitbucket.org\n/team/app",
        "https://bitbucket.org/team\n/app",
        "git@bitbucket.org\n:team/app",
        "git@bitbucket.org:team/app\n.git",
    ],
)
def test_line_breaks_inside_are_not_taken(url: str) -> None:
    assert gitrepos.parse(url) is None


@pytest.mark.parametrize(
    "url",
    [
        "https://bitbucket.org/team/app.git",
        "https://bitbucket.org/team/app",
        "https://someone@bitbucket.org/team/app.git",
        "https://BitBucket.org/team/app/",
        "git@bitbucket.org:team/app.git",
        "ssh://git@bitbucket.org/team/app.git",
    ],
)
def test_every_usual_url_names_the_same_repository(url: str) -> None:
    assert gitrepos.parse(url) == APP


def test_subgroups_are_kept() -> None:
    assert gitrepos.parse("https://gitlab.com/a/b/c.git") == Repo("gitlab.com", "a/b/c")


@pytest.mark.parametrize(
    "url",
    [
        "http://bitbucket.org/team/app.git",  # not encrypted
        "https://bitbucket.org/app.git",  # no team
        "https://bitbucket.org/team/../other.git",
        "https://bitbucket.org/team/app.git?x=1",
        "https://bitbucket.org:8443/team/app.git",
        "https://localhost/team/app.git",
        "file:///tmp/team/app.git",
        "/tmp/team/app.git",
        "team/app",
    ],
)
def test_other_urls_are_not_taken(url: str) -> None:
    assert gitrepos.parse(url) is None


def test_the_endpoint_is_the_proxys_git_port() -> None:
    assert APP.url == "https://bitbucket.org/team/app.git"
    assert APP.endpoint == "http://127.0.0.1:3130/bitbucket.org/team/app.git"


def test_an_ssh_only_label_is_left_out_of_the_https_host() -> None:
    assert gitrepos.parse("git@ssh.example.com:team/app.git") == Repo(
        "example.com", "team/app"
    )
    assert gitrepos.https_host("altssh.example.com") == "example.com"
    assert gitrepos.https_host("ssh.com") == "ssh.com"


def _ssh_g(tmp_path: Path, config: str, host: str) -> Ssh | None:
    """resolve_ssh with `config` as the only ssh configuration."""
    (tmp_path / "config").write_text(config, encoding="utf-8")
    real = subprocess.run

    def run(args: list[str], **kwargs: object) -> object:
        return real([args[0], "-F", str(tmp_path / "config"), *args[1:]], **kwargs)  # type: ignore[call-overload]

    with mock.patch.object(gitrepos.subprocess, "run", run):
        return gitrepos.resolve_ssh(host, "", 0)


def test_an_alias_is_resolved_as_ssh_does(tmp_path: Path) -> None:
    ssh = _ssh_g(
        tmp_path,
        "Host work-git\n  HostName git.example.com\n  User git\n  Port 2222\n",
        "work-git",
    )
    assert ssh is not None
    assert (ssh.user, ssh.hostname, ssh.port) == ("git", "git.example.com", 2222)
    assert ssh.url("team/app.git") == "ssh://git@git.example.com:2222/team/app.git"
    assert ssh.known_hosts_name == "[git.example.com]:2222"


@pytest.mark.parametrize("host", ["-oProxyCommand=x", "a;b", "a b", "$(x)", ""])
def test_a_host_ssh_could_misread_is_not_resolved(host: str) -> None:
    with mock.patch.object(gitrepos.subprocess, "run") as run:
        assert gitrepos.resolve_ssh(host, "", 0) is None
    run.assert_not_called()


def _resolver(
    table: dict[str, Ssh],
) -> gitrepos.Resolver:
    return lambda host, user, port: table.get(host)


WORK = Ssh("git", "git.example.com", 22, ("~/.ssh/known_hosts",))


def test_an_aliased_remote_names_the_real_repository() -> None:
    remote = gitrepos.remote(
        "work", "git@work-git:team/app.git", _resolver({"work-git": WORK})
    )
    assert remote.repo == Repo("git.example.com", "team/app")
    assert remote.ssh == WORK
    assert remote.shown == "git.example.com/team/app"


def test_an_aliased_ssh_remote_is_written_out_with_its_host_key() -> None:
    remote = gitrepos.remote(
        "work", "git@work-git:team/app.git", _resolver({"work-git": WORK})
    )
    setup = gitrepos.setup(
        [remote],
        lambda repo: None,
        host_keys=lambda ssh: ["git.example.com ssh-ed25519 AAAA"],
    )
    assert setup.tokens == []
    assert setup.rewrites == [
        ("ssh://git@git.example.com/team/app.git", "git@work-git:team/app.git")
    ]
    assert setup.known_hosts == ["git.example.com ssh-ed25519 AAAA"]
    assert setup.unknown_hosts == []


def test_a_plain_ssh_remote_needs_no_rewrite_but_gets_its_host_key() -> None:
    remote = gitrepos.remote(
        "origin",
        "git@git.example.com:team/app.git",
        _resolver({"git.example.com": WORK}),
    )
    setup = gitrepos.setup([remote], lambda repo: None, host_keys=lambda ssh: [])
    assert setup.rewrites == []
    assert setup.unknown_hosts == ["git.example.com"]


def test_host_keys_only_for_hosts_the_sandbox_may_reach() -> None:
    remote = gitrepos.remote(
        "work", "git@work-git:team/app.git", _resolver({"work-git": WORK})
    )
    keys = mock.Mock(return_value=["k"])
    setup = gitrepos.setup(
        [remote], lambda repo: None, reachable=lambda host: False, host_keys=keys
    )
    keys.assert_not_called()
    assert setup.known_hosts == []


APP_REMOTE = gitrepos.remote("bb", "https://someone@bitbucket.org/team/app.git")


def test_a_remote_with_a_token_goes_to_the_git_port() -> None:
    other = gitrepos.remote("origin", "https://github.com/me/app.git")
    setup = gitrepos.setup(
        [APP_REMOTE, other],
        lambda repo: "x-token-auth:test-token" if repo == APP else None,
    )
    assert setup.tokens == [(APP, "x-token-auth:test-token")]
    assert {target for target, _ in setup.rewrites} == {APP.endpoint}
    prefixes = [prefix for _, prefix in setup.rewrites]
    assert APP_REMOTE.url in prefixes
    assert "git@bitbucket.org:team/app.git" in prefixes
    assert not any("github" in p for p in prefixes)


def test_an_aliased_ssh_remote_with_a_token_goes_to_the_git_port() -> None:
    remote = gitrepos.remote(
        "work", "git@work-git:team/app.git", _resolver({"work-git": WORK})
    )
    repo = Repo("git.example.com", "team/app")
    setup = gitrepos.setup([remote], lambda r: "u:test-token" if r == repo else None)
    assert setup.tokens == [(repo, "u:test-token")]
    assert (repo.endpoint, "git@work-git:team/app.git") in setup.rewrites
    assert setup.known_hosts == []  # over HTTPS: no SSH host key


def test_tokens_are_kept_per_folder_and_repository() -> None:
    assert (
        gitrepos.token_name("app-1a2b3c", APP)
        == "git:app-1a2b3c:bitbucket.org:team:app"
    )
    assert "/" not in gitrepos.token_name("app-1a2b3c", Repo("x.org", "a/b/c"))


def _rewritten(tmp_path: Path, pairs: list[tuple[str, str]], url: str) -> str:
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


def _token_setup(url: str) -> gitrepos.Setup:
    return gitrepos.setup(
        [gitrepos.remote("bb", url)], lambda repo: "u:t" if repo == APP else None
    )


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
    setup = _token_setup("git@bitbucket.org:team/app")
    assert _rewritten(tmp_path, setup.rewrites, url) == APP.endpoint


@pytest.mark.parametrize(
    "url",
    [
        "https://bitbucket.org/team/app-docs.git",
        "git@bitbucket.org:team/application.git",
        "ssh://git@bitbucket.org/team/app2.git",
        "https://bitbucket.org/team/app-docs",
    ],
)
def test_repositories_whose_names_start_alike_are_left_alone(
    tmp_path: Path, url: str
) -> None:
    setup = _token_setup("https://bitbucket.org/team/app.git")
    assert _rewritten(tmp_path, setup.rewrites, url) == url


def test_remotes_are_read_from_git_config_as_a_file(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    git = ["git", "-C", str(tmp_path)]
    subprocess.run(
        [*git, "remote", "add", "origin", "git@github.com:me/app.git"], check=True
    )
    subprocess.run(
        [*git, "remote", "add", "bb", "https://bitbucket.org/team/app.git"], check=True
    )
    subprocess.run(
        [*git, "config", "remote.bb.pushurl", "git@bb-alias:team/app.git"], check=True
    )
    assert sorted(gitrepos.remotes(tmp_path)) == [
        ("bb", "git@bb-alias:team/app.git"),
        ("bb", "https://bitbucket.org/team/app.git"),
        ("origin", "git@github.com:me/app.git"),
    ]
    assert gitrepos.remotes(tmp_path / "nowhere") == []


def test_a_worktrees_remotes_are_read_from_the_main_repository(tmp_path: Path) -> None:
    main = tmp_path / "main"
    subprocess.run(["git", "init", "-q", str(main)], check=True)
    git = ["git", "-C", str(main), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    subprocess.run(
        [*git, "remote", "add", "bb", "https://bitbucket.org/team/app.git"], check=True
    )
    subprocess.run([*git, "worktree", "add", "-q", str(tmp_path / "wt")], check=True)
    assert gitrepos.remotes(tmp_path / "wt") == [
        ("bb", "https://bitbucket.org/team/app.git")
    ]


def test_a_git_file_not_naming_a_git_directory_gives_no_remotes(tmp_path: Path) -> None:
    (tmp_path / ".git").write_text("something else\n", encoding="utf-8")
    assert gitrepos.remotes(tmp_path) == []


def test_known_host_lines_come_from_your_known_hosts(tmp_path: Path) -> None:
    known = tmp_path / "known_hosts"
    known.write_text(
        f"git.example.com {public_key(b'k')}\nother.example.com {public_key(b'd')}\n",
        encoding="utf-8",
    )
    ssh = Ssh("git", "git.example.com", 22, (str(known),))
    assert gitrepos.known_host_lines(ssh) == [f"git.example.com {public_key(b'k')}"]
