# SPDX-License-Identifier: GPL-3.0-or-later
"""What the agent may propose while it sets the sandbox up, and never may."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from agentic_sandboxes import approval, proposal
from agentic_sandboxes import config as cfg
from agentic_sandboxes.proposal import ProposalError
from tests.helpers import commit, touch


@pytest.fixture
def config(tmp_path: Path) -> cfg.Config:
    root = (tmp_path / "app").resolve()
    touch(root, ".env.testing")
    touch(root, "certs/a.key")
    touch(root, ".gitignore", "ignored.txt\n")
    touch(root, "ignored.txt", "not for the agent")
    commit(root)
    url = "https://github.com/me/app.git"
    subprocess.run(["git", "-C", str(root), "remote", "add", "origin", url], check=True)
    cfg.create(root, "claude")
    return cfg.load(root)


def read(config: cfg.Config, text: str, wide: bool = True) -> proposal.Proposal:
    touch(proposal.folder(config), proposal.FILE_NAME, text)
    found = proposal.read(config, wide)
    assert found is not None
    proposal.preview(config, found)
    return found


@pytest.mark.parametrize(
    "text",
    [
        # No key for them at all.
        "host_values: {X: id}",
        "mounts: [{name: /etc, why: w}]",
        "host_ports: [{name: 22, why: w}]",
        "outbound: open",
        "auth: {x: {token: stored}}",
        # No way to name a credential, or to give one.
        "mcp: [{name: a, why: w, server: {type: http, url: 'https://a.example/', "
        "auth: github}}]",
        "mcp: [{name: a, why: w, server: {type: http, url: 'https://a.example/', "
        "headersHelper: x}}]",
        "mcp: [{name: a, why: w, server: {type: http, url: 'https://a.example/', "
        "headers: {authorization: x}}}]",
        "api_tokens: [{name: api.github.com, why: w, auth: github}]",
        "git_tokens: [{name: origin, why: w, token: x}]",
        # A token goes over https, to a host name.
        "mcp: [{name: a, why: w, token: true, server: {command: x}}]",
        "mcp: [{name: a, why: w, token: true, server: {type: http, "
        "url: 'http://a.example/'}}]",
        # A remote this folder doesn't have.
        "git_tokens: [{name: evil, why: w}]",
        # A stand-in: for a hidden file, and one git holds here.
        "replace: [{name: src.py, with: .env.testing, why: w}]",
        "replace: [{name: .env, with: ignored.txt, why: w}]",
        "replace: [{name: .env, with: certs/a.key, why: w}]",
        "replace: [{name: .env, with: ../x, why: w}]",
        "replace: [{name: .env, with: /etc/passwd, why: w}]",
        "replace: [{name: .env, with: gone.txt, why: w}]",
        # What is hidden stays out.
        "copy: [{name: .env, why: w}]",
        "copy: [{name: secrets/a.txt, why: w}]",
        "copy: [{name: ../other, why: w}]",
        "copy: [{name: .GIT/config, why: w}]",
        "copy: [{name: sub/.git, why: w}]",
        # YAML that has no end, or that Python can't read.
        "mcp: [{name: a, why: w, server: &a {command: x, args: [*a]}}]",
        "env: [{name: A, value: 2024-99-99, why: w}]",
        "env: " + "[" * 5000,
        # Variables agbox or the agent's login depend on.
        "env: [{name: ANTHROPIC_BASE_URL, value: 'https://e.example', why: w}]",
        "env: [{name: A, value: 1, why: w}]",
        'env: [{name: A, value: "\\e[2J", why: w}]',
        "env: [{name: A, value: x}]",
        "env: [{name: A, value: x, why: w}, {name: A, value: y, why: w}]",
        "hidden: ['*']",
    ],
)
def test_it_is_refused_whole(config: cfg.Config, text: str) -> None:
    with pytest.raises(ProposalError):
        read(config, text)


@pytest.mark.parametrize(
    "key", ["hidden", "replace", "copy", "env", "mcp", "git_tokens", "api_tokens"]
)
def test_no_other_session_may_propose_them(config: cfg.Config, key: str) -> None:
    with pytest.raises(ProposalError, match="only you can change"):
        read(config, f"{key}: [{{name: origin, why: w}}]", wide=False)


def test_each_host_has_a_token_of_its_own(config: cfg.Config) -> None:
    text = (
        "api_tokens: [{name: a-b.example.com, why: w}, {name: a.b.example.com, why: w}]"
    )
    names = [item.token.auth for item in read(config, text).more if item.token]
    assert names == ["api-a-b_example_com", "api-a_b_example_com"]
    # Its host is allowed with it, and shown so.
    assert len(read(config, text).domains) == 2


def test_what_lets_something_in_or_out_is_shown_apart(config: cfg.Config) -> None:
    text = """
git_tokens: [{name: origin, why: "push\\e[2J"}]
hidden: [{name: x.txt, why: w}]
copy: [{name: ignored.txt, why: w}]
"""
    lines = proposal.describe(config, read(config, text))
    apart = next(i for i, line in enumerate(lines) if "look at these" in line)
    assert any("x.txt" in line for line in lines[:apart])
    risky = "\n".join(lines[apart:])
    assert "github.com/me/app" in risky and "ignored.txt" in risky
    assert "\x1b" not in risky


def test_what_is_set_is_left_out_and_a_change_names_the_old(
    config: cfg.Config,
) -> None:
    text = "env: [{name: A, value: '1', why: w}]\nhidden: [{name: .env, why: w}]"
    proposal.apply(config, read(config, text))
    now = cfg.load(config.root)
    assert now.env == {"A": "1"} and now.hidden == config.hidden
    assert read(now, text).empty
    changed = proposal.describe(now, read(now, text.replace("'1'", "'2'")))
    assert any("instead of: 1" in line for line in changed)


def test_comments_in_agbox_yaml_stay(config: cfg.Config) -> None:
    before = config.settings_file.read_text()
    text = """
hidden: [{name: x.txt, why: a password}]
replace: [{name: .env, with: .env.testing, why: w}]
"""
    proposal.apply(config, read(config, text))
    after = config.settings_file.read_text().splitlines()
    assert "    - x.txt  # a password" in after
    assert [c for c in before.splitlines() if c.strip().startswith("#")] == [
        c for c in after if c.strip().startswith("#")
    ]


def test_a_remote_changed_since_it_was_shown_is_not_approved(
    config: cfg.Config,
) -> None:
    approval.approve(config)
    found = read(config, "git_tokens: [{name: origin, why: w}]")
    moved = "https://github.com/other/app.git"
    subprocess.run(
        ["git", "-C", str(config.root), "remote", "set-url", "origin", moved],
        check=True,
    )
    now = proposal.apply(config, found).config
    assert approval.pin_changes(now, approval.remotes_text(now))
