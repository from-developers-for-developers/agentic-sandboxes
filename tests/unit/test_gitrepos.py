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


def test_patterns() -> None:
    under = gitrepos.pattern("bitbucket.org/Team/*")
    assert under == gitrepos.Pattern("bitbucket.org", "Team", True)
    assert under.matches(Repo("bitbucket.org", "Team/app"))
    assert not under.matches(Repo("bitbucket.org", "Teams/app"))
    exact = gitrepos.pattern("Example.com/a/b.git")
    assert exact == gitrepos.Pattern("example.com", "a/b", False)
    assert exact.text == "example.com/a/b"
    assert gitrepos.pattern("example.com/*") == gitrepos.Pattern(
        "example.com", "", True
    )
    for bad in ("example.com/a", "example.com/a/../b", "nohost/a/b", "x"):
        assert gitrepos.pattern(bad) is None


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


def _git(*args: str) -> None:
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "protocol.file.allow=always",
            *args,
        ],
        check=True,
        capture_output=True,
    )


def test_a_git_file_naming_another_repository_gives_no_remotes(tmp_path: Path) -> None:
    other = tmp_path / "other"
    _git("init", "-q", str(other))
    _git(
        "-C", str(other), "remote", "add", "origin", "https://example.com/private/x.git"
    )
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / ".git").write_text(f"gitdir: {other / '.git'}\n")
    assert gitrepos.remotes(folder) == []
    assert "doesn't belong to this folder" in gitrepos.unreadable(folder)


def test_a_fake_worktree_pointing_at_another_repository_gives_no_remotes(
    tmp_path: Path,
) -> None:
    # A gitdir the agent wrote in the folder, its commondir another repo's.
    other = tmp_path / "other"
    _git("init", "-q", str(other))
    _git(
        "-C", str(other), "remote", "add", "origin", "https://example.com/private/x.git"
    )
    folder = tmp_path / "folder"
    fake = folder / "fake"
    fake.mkdir(parents=True)
    (fake / "commondir").write_text(f"{other / '.git'}\n")
    (fake / "gitdir").write_text(f"{folder / '.git'}\n")
    (folder / ".git").write_text("gitdir: fake\n")
    assert gitrepos.remotes(folder) == []


def test_a_submodule_reads_its_own_git_directory(tmp_path: Path) -> None:
    inner = tmp_path / "inner"
    _git("init", "-q", str(inner))
    _git("-C", str(inner), "commit", "-q", "--allow-empty", "-m", "x")
    outer = tmp_path / "outer"
    _git("init", "-q", str(outer))
    _git("-C", str(outer), "submodule", "add", "-q", str(inner), "sub")
    assert gitrepos.remotes(outer / "sub") == [("origin", str(inner))]
    assert gitrepos.unreadable(outer / "sub") == ""


def test_remotes_with_control_characters_are_left_out(tmp_path: Path) -> None:
    _git("init", "-q", str(tmp_path))
    config = tmp_path / ".git" / "config"
    config.write_text(
        config.read_text()
        + '[remote "origin"]\n\turl = https://example.com/a/b.git\n'
        + '[remote "evil"]\n\turl = https://example.com/\x1b[2Ja/b.git\n'
    )
    assert gitrepos.remotes(tmp_path) == [("origin", "https://example.com/a/b.git")]


@pytest.mark.parametrize(
    "url",
    [
        "https://me:secret@example.com/team/app.git",
        f"https://{'t' * 40}@example.com/team/app.git",
        "ssh://me:secret@example.com/team/app.git",
        "https://a%40b@example.com/team/app.git",
        # Token-shaped user parts (plainly made up): long, letters and digits.
        "https://abcdefghij0123456789@example.com/team/app.git",
        "https://zz_aaaaaaaaaaaaaaaa1@example.com/team/app.git",
    ],
)
def test_a_secret_in_the_url_is_masked_and_the_remote_gets_nothing(url: str) -> None:
    remote = gitrepos.remote("origin", url, lambda host, user, port: None)
    assert remote.secret
    assert remote.repo is None
    user = url.split("://", 1)[1].rpartition("@")[0]
    assert user not in remote.url
    assert remote.url.startswith(url.split("://")[0] + "://***@example.com/")


@pytest.mark.parametrize(
    "url",
    [
        "https://someone@example.com/team/app.git",
        "https://x-token-auth@example.com/team/app.git",
        "git@example.com:team/app.git",
    ],
)
def test_a_plain_user_name_is_not_a_secret(url: str) -> None:
    assert not gitrepos.secret_user(url)


def test_a_user_part_does_not_hide_the_host() -> None:
    remote = gitrepos.remote("origin", "https://github.com@evil.example/a/b.git")
    assert remote.repo == Repo("evil.example", "a/b")


def test_files_the_agent_wrote_in_a_folder_named_worktrees_are_no_worktree(
    tmp_path: Path,
) -> None:
    # gitdir: w, w/commondir ../.., w/gitdir ../.git: all inside the folder,
    # and the folder's parent's config is another repository's.
    code = tmp_path / "code"
    root = code / "worktrees"
    (root / "w").mkdir(parents=True)
    (code / "config").write_text(
        '[remote "x"]\n\turl = https://example.com/other/secret-repo.git\n',
        encoding="utf-8",
    )
    (root / ".git").write_text("gitdir: w\n", encoding="utf-8")
    (root / "w" / "commondir").write_text("../..\n", encoding="utf-8")
    (root / "w" / "gitdir").write_text("../.git\n", encoding="utf-8")
    assert gitrepos.remotes(root) == []


@pytest.mark.parametrize(
    "path", ["team/Secret", "Team/Secret", "team/secret.git.git", "TEAM/SECRET.git"]
)
def test_a_pattern_matches_paths_as_hosts_compare_them(path: str) -> None:
    found = gitrepos.pattern("github.com/team/*")
    assert found is not None
    assert found.matches(Repo("github.com", path))
    exact = gitrepos.pattern("github.com/team/secret")
    assert exact is not None and exact.matches(Repo("github.com", path))


def test_repo_keys_agree_with_the_proxys() -> None:
    from agentic_sandboxes import sandbox_proxy

    for path in ("Team/Secret", "team/secret.git.git", "a/b.GIT", "a/b"):
        assert gitrepos.repo_key(path) == sandbox_proxy.repo_key(path)
    assert gitrepos.repo_key("Team/Secret.git.git") == "team/secret"


@pytest.mark.parametrize(
    "url",
    [
        "https://abcdefghij0123456789@example.com/abcdefghij0123456789/app.git",
        "https://Org2024TeamExample@example.com/org2024teamexample/team/app.git",
    ],
)
def test_a_user_part_the_path_repeats_is_a_name(url: str) -> None:
    assert not gitrepos.secret_user(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://abcdefghij0123456789@example.com/team/app.git",
        "https://zz_aaaaaaaaaaaaaaaa1@example.com/zz/app.git",
        # After ? or #, not part of the path.
        "https://abcdefghij0123456789@example.com/x/app#/abcdefghij0123456789",
        "https://abcdefghij0123456789@example.com/x/app?/abcdefghij0123456789",
        "abcdefghij0123456789@example.com:x/app#/abcdefghij0123456789",
    ],
)
def test_a_token_shaped_user_part_not_in_the_path_is_a_secret(url: str) -> None:
    assert gitrepos.secret_user(url)
