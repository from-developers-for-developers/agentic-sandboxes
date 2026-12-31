# SPDX-License-Identifier: GPL-3.0-or-later
"""`auth:` and `git:` in agbox.yaml: parsing, the old keys, global entries
and tokens."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import auth
from agentic_sandboxes import config as cfg
from tests.helpers import edit_config, project


def settings(root: Path, auth_yaml: str = "", access_yaml: str = "") -> cfg.Config:
    """The folder's agbox.yaml with these `auth` and `git.access` blocks."""
    if auth_yaml:
        edit_config(root, "auth: {}\n", "auth:\n" + auth_yaml)
    if access_yaml:
        edit_config(root, "  access: {}\n", "  access:\n" + access_yaml)
    return cfg.load(root)


def test_auth_and_access_are_read(tmp_path: Path) -> None:
    root = project(tmp_path)
    config = settings(
        root,
        "  deploy:\n    token: 'op://V/Deploy/credential'\n  bb:\n    token: stored\n",
        "    origin: deploy\n    upstream: bb\n",
    )
    assert config.auth["deploy"].reference == "op://V/Deploy/credential"
    assert config.auth["bb"].reference is None
    assert config.auth["bb"].token_name == f"auth:{config.folder_id}:bb"
    assert config.git_access == {"origin": "deploy", "upstream": "bb"}


def test_the_template_round_trips(tmp_path: Path) -> None:
    root = (tmp_path / "app").resolve()
    root.mkdir()
    cfg.create(
        root,
        "claude",
        git_identity={"name": "A", "email": "a@example.com"},
        auth={
            "deploy": {"token": "op://V/D/f", "user": "me"},
            "bb": {"token": "stored"},
        },
        access={"origin": "deploy", "upstream": "bb"},
    )
    config = cfg.load(root)
    assert config.git_identity == {"name": "A", "email": "a@example.com"}
    assert config.auth["deploy"].written == {"token": "op://V/D/f", "user": "me"}
    assert config.auth["bb"].written == {"token": "stored"}
    assert config.git_access == {"origin": "deploy", "upstream": "bb"}


@pytest.mark.parametrize(
    ("auth_yaml", "access_yaml", "message"),
    [
        ("  a:\n    token: abc123\n", "", "the token itself is never written here"),
        ("  a:\n    token: 'op://v/i'\n", "", "the token itself is never written here"),
        ("  a:\n    token: stored\n    user: me\n", "", "`user` goes with a 1Password"),
        (
            "  a:\n    token: 'op://v/i/f'\n    user: 'a b'\n",
            "",
            "user: a user name or email",
        ),
        ("  a:\n    token: 'op://v/i/f'\n    ssh: k.pub\n", "", "`ssh:` is gone"),
        ("  a:\n    user: me\n", "", "give `token: stored`"),
        ("  a:\n    token: stored\n    x: 1\n", "", "give `token: stored`"),
        ("  a b:\n    token: stored\n", "", "a name is"),
        ("", "    origin: nobody\n", "which `auth` doesn't have"),
        # A credential goes to the remotes you name: no every remote, no
        # repository pattern, no URL.
        ("  a:\n    token: stored\n", '    "*": a\n', "name the remote"),
        ("  a:\n    token: stored\n", "    example.com/team/*: a\n", "name the"),
        ("  a:\n    token: stored\n", "    example.com/team/app: a\n", "name the"),
        (
            "  a:\n    token: stored\n",
            "    'https://example.com/team/app.git': a\n",
            "patterns and URLs are gone",
        ),
        ("  a:\n    token: stored\n", "    'git@example.com:t/a': a\n", "name the"),
    ],
)
def test_bad_auth_or_access_is_refused(
    tmp_path: Path, auth_yaml: str, access_yaml: str, message: str
) -> None:
    with pytest.raises(cfg.ConfigError, match=message):
        settings(project(tmp_path), auth_yaml, access_yaml)


@pytest.mark.parametrize(
    ("old", "says"),
    [
        ("ssh_key: ~/.ssh/deploy", "token: stored"),
        ("ssh_agent: [~/.ssh/deploy.pub]", "token: stored"),
        ("ssh_agent_socket: SSH_AUTH_SOCK", "`ssh_agent_socket` is gone"),
        ("git_identity: {name: A}", "`identity` under `git`"),
        ("agent_credentials: proxy", "`agent_credentials` is gone"),
        ("agent_login: host", "`agent_login` is gone"),
    ],
)
def test_old_keys_say_what_to_write_instead(
    tmp_path: Path, old: str, says: str
) -> None:
    root = project(tmp_path)
    (root / cfg.CONFIG_NAME).write_text(
        (root / cfg.CONFIG_NAME).read_text() + old + "\n"
    )
    with pytest.raises(cfg.ConfigError, match=says.replace("(", r"\(")):
        cfg.load(root)


def test_global_auth_is_under_the_folders_own(tmp_path: Path) -> None:
    folder = cfg.global_dir()
    folder.mkdir(parents=True)
    cfg.create(
        folder,
        "claude",
        auth={"bb": {"token": "stored"}, "deploy": {"token": "op://V/G/f"}},
    )
    root = project(tmp_path)
    config = settings(root, "  deploy:\n    token: stored\n")
    assert config.auth["bb"].token_name == "auth:global:bb"
    assert config.auth["deploy"].reference is None  # the folder's wins
    assert config.auth["deploy"].scope == config.folder_id


@pytest.mark.parametrize(
    "ssh",
    ["~/.ssh/deploy.pub", "{key: ~/.ssh/deploy.pub, agent: /run/agent.sock}"],
)
def test_an_ssh_key_is_refused_with_how_to_make_a_token(
    tmp_path: Path, ssh: str
) -> None:
    root = project(tmp_path)
    with pytest.raises(cfg.ConfigError) as error:
        settings(root, f"  deploy:\n    ssh: {ssh}\n", "    origin: deploy\n")
    message = str(error.value)
    assert str(root / cfg.CONFIG_NAME) in message
    assert "auth: `deploy`: `ssh:` is gone" in message
    assert "token: stored" in message and "agbox auth set deploy" in message
    assert "git-and-credentials.md" in message


def test_an_api_token_is_read_only_for_a_host_the_outbound_list_reaches(
    tmp_path: Path,
) -> None:
    from agentic_sandboxes import outbound
    from agentic_sandboxes.cli import sandbox
    from agentic_sandboxes.errors import AgboxError

    root = project(tmp_path)
    edit_config(root, "auth: {}\n", "auth:\n  bb:\n    token: stored\n")
    edit_config(
        root,
        "  mcp: {}\n",
        "  mcp: {claude: {bb: {type: http, url: 'https://api.bitbucket.org/mcp',"
        " auth: bb}}}\n",
    )
    config = cfg.load(root)
    with (
        mock.patch.object(auth, "token", return_value="user:tok-test") as token,
        mock.patch.object(outbound, "reaches", return_value=False),
        pytest.raises(AgboxError, match="agbox allow api.bitbucket.org"),
    ):
        sandbox._api_tokens(config, "claude")
    token.assert_not_called()
    with (
        mock.patch.object(auth, "token", return_value="user:tok-test"),
        mock.patch.object(outbound, "reaches", return_value=True),
    ):
        assert sandbox._api_tokens(config, "claude") == ["user:tok-test"]
