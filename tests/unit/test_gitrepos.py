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
    assert "ssh://git@bitbucket.org/team/app" in prefixes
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
