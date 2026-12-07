# SPDX-License-Identifier: GPL-3.0-or-later
"""git_repos: repository URLs, the folder's remotes, and git's rewrites."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from agentic_sandboxes import gitrepos
from agentic_sandboxes.gitrepos import Repo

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


def test_rewrites_cover_the_usual_spellings_and_the_folders_own_remotes() -> None:
    remote = "https://someone@bitbucket.org/team/app.git"
    pairs = gitrepos.rewrites([APP], [remote, "git@github.com:me/app.git"])
    prefixes = [prefix for endpoint, prefix in pairs]
    assert {endpoint for endpoint, _ in pairs} == {APP.endpoint}
    assert "https://bitbucket.org/team/app.git" in prefixes
    assert "git@bitbucket.org:team/app.git" in prefixes
    assert "ssh://git@bitbucket.org/team/app.git" in prefixes
    assert remote in prefixes
    assert not any("github" in p for p in prefixes)


def test_remotes_are_read_from_git_config_as_a_file(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for name, url in (
        ("origin", "git@github.com:me/app.git"),
        ("bb", "https://bitbucket.org/team/app.git"),
    ):
        subprocess.run(
            ["git", "-C", str(tmp_path), "remote", "add", name, url], check=True
        )
    assert sorted(gitrepos.remotes(tmp_path)) == [
        ("bb", "https://bitbucket.org/team/app.git"),
        ("origin", "git@github.com:me/app.git"),
    ]
    assert gitrepos.remotes(tmp_path / "nowhere") == []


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


@pytest.mark.parametrize(
    "url",
    [
        "https://bitbucket.org/team/app.git",
        "git@bitbucket.org:team/app.git",
        "ssh://git@bitbucket.org/team/app.git",
        "git@bitbucket.org:team/app",  # the folder's own remote
    ],
)
def test_the_listed_repositorys_urls_go_to_the_git_port(
    tmp_path: Path, url: str
) -> None:
    pairs = gitrepos.rewrites([APP], ["git@bitbucket.org:team/app"])
    assert _rewritten(tmp_path, pairs, url) == APP.endpoint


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
    pairs = gitrepos.rewrites([APP], ["https://bitbucket.org/team/app.git"])
    assert _rewritten(tmp_path, pairs, url) == url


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
