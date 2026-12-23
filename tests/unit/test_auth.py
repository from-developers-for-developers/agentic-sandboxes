# SPDX-License-Identifier: GPL-3.0-or-later
"""`auth:` and `git:` in agbox.yaml: parsing, the old keys, global entries,
reading keys, and finding the SSH agent that holds them."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import auth, sshkeys
from agentic_sandboxes import config as cfg
from tests.helpers import edit_config, project, public_key, touch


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
        "  deploy:\n    ssh: ~/.ssh/app.pub\n  bb:\n    token: stored\n",
        "    origin: deploy\n    upstream: bb\n",
    )
    assert config.auth["deploy"].ssh == "~/.ssh/app.pub"
    assert config.auth["bb"].token
    assert config.auth["bb"].token_name == f"auth:{config.folder_id}:bb"
    assert config.git_access == {"origin": "deploy", "upstream": "bb"}


def test_the_template_round_trips(tmp_path: Path) -> None:
    root = (tmp_path / "app").resolve()
    root.mkdir()
    cfg.create(
        root,
        "claude",
        git_identity={"name": "A", "email": "a@example.com"},
        auth={"deploy": {"ssh": public_key(b"k")}, "bb": {"token": "stored"}},
        access={"origin": "deploy", "upstream": "bb"},
    )
    config = cfg.load(root)
    assert config.git_identity == {"name": "A", "email": "a@example.com"}
    assert config.auth["deploy"].ssh == public_key(b"k")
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
        ("  a:\n    token: 'op://v/i/f'\n    ssh: k.pub\n", "", "exactly one of"),
        ("  a:\n    ssh: x\n    token: stored\n", "", "exactly one"),
        ("  a b:\n    token: stored\n", "", "a name is"),
        ("  a:\n    ssh: {key: x, port: 2}\n", "", "`key`"),
        ("", "    origin: nobody\n", "which `auth` doesn't have"),
        # A credential goes to the remotes you name: no every remote, no
        # repository pattern, no URL.
        ("  a:\n    token: stored\n", '    "*": a\n', "name the remote"),
        ("  a:\n    ssh: k.pub\n", '    "*": a\n', "name the remote"),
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
        ("ssh_key: ~/.ssh/deploy", "ssh: ~/.ssh/deploy"),
        ("ssh_agent: [~/.ssh/deploy.pub]", "ssh: ~/.ssh/deploy.pub"),
        ("ssh_agent_socket: SSH_AUTH_SOCK", "finds the SSH agent"),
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
        auth={"bb": {"token": "stored"}, "deploy": {"ssh": public_key(b"g")}},
    )
    root = project(tmp_path)
    config = settings(root, "  deploy:\n    ssh: " + public_key(b"f") + "\n")
    assert config.auth["bb"].token_name == "auth:global:bb"
    assert config.auth["deploy"].ssh == public_key(b"f")  # the folder's wins
    assert config.auth["deploy"].scope == config.folder_id


# ---- reading keys


def entry(ssh: str, base: Path, agent: str | None = None) -> cfg.Auth:
    return cfg.Auth("deploy", "f", base, ssh=ssh, agent=agent)


def test_a_public_key_line_or_file_is_read(tmp_path: Path) -> None:
    config = cfg.load(project(tmp_path))
    line = public_key(b"k", "me@laptop")
    key = auth.ssh_key(entry(line, tmp_path), config)
    assert key.public == public_key(b"k")
    pub = touch(tmp_path, "keys/deploy.pub", line + "\n")
    touch(tmp_path, "keys/deploy", "-----BEGIN OPENSSH PRIVATE KEY-----\n")
    from_file = auth.ssh_key(entry("keys/deploy.pub", tmp_path), config)
    assert from_file.fingerprint == key.fingerprint
    assert from_file.beside == pub.with_suffix("")


def test_a_private_key_file_is_copied_in(tmp_path: Path) -> None:
    config = cfg.load(project(tmp_path))
    private = touch(tmp_path, "keys/deploy", "-----BEGIN OPENSSH PRIVATE KEY-----\n")
    key = auth.ssh_key(entry(str(private), tmp_path), config)
    assert key.public is None
    assert key.private_file == private


def test_a_key_in_the_folder_or_not_a_key_is_refused(tmp_path: Path) -> None:
    root = project(tmp_path)
    config = cfg.load(root)
    inside = touch(root, "keys/deploy.pub", public_key(b"k"))
    with pytest.raises(cfg.ConfigError, match="inside this folder"):
        auth.ssh_key(entry(str(inside), tmp_path), config)
    with pytest.raises(cfg.ConfigError, match="not a public key"):
        auth.ssh_key(entry("ssh-ed25519 not-base64!", tmp_path), config)


# ---- which agent holds the keys


def key(seed: bytes, name: str = "deploy") -> auth.SshKey:
    parsed = sshkeys.parse_lines(public_key(seed))[0]
    return auth.SshKey(name, parsed.line, parsed.fingerprint)


def agents(*held: tuple[str, list[bytes]]) -> object:
    """sshkeys.agents and agent_keys answering with these agents and keys."""
    found = [
        sshkeys.Agent(name, Path(f"/run/{name}.sock"), usual=i == 0)
        for i, (name, _) in enumerate(held)
    ]
    keys = {
        a.name: sshkeys.parse_lines("\n".join(public_key(s) for s in seeds))
        for a, (_, seeds) in zip(found, held, strict=True)
    }
    return (
        mock.patch.object(sshkeys, "agents", return_value=found),
        mock.patch.object(sshkeys, "agent_keys", side_effect=lambda a: keys[a.name]),
    )


def test_the_agent_holding_every_key_is_found() -> None:
    first, second = agents(("your SSH agent", [b"x"]), ("1Password", [b"a", b"b"]))
    with first, second:
        found = auth.find_agent([key(b"a"), key(b"b", "other")])
    assert found.socket == Path("/run/1Password.sock")


def test_keys_split_across_agents_say_which_is_where() -> None:
    first, second = agents(("your SSH agent", [b"a"]), ("1Password", [b"b"]))
    with first, second:
        found = auth.find_agent([key(b"a"), key(b"b", "other")])
    assert found.socket is None
    text = auth.explain(found)
    assert "your SSH agent: deploy" in text
    assert "1Password: other" in text


def test_a_key_in_no_agent_names_the_agents_asked() -> None:
    first, second = agents(("your SSH agent", []), ("1Password", [b"x"]))
    with first, second:
        found = auth.find_agent([key(b"a")])
    assert found.socket is None
    assert [k.auth for k in found.missing] == ["deploy"]
    text = auth.explain(found)
    assert "no SSH agent here holds the key of deploy" in text
    assert "your SSH agent, 1Password" in text


def test_key_files_need_no_agent() -> None:
    private = auth.SshKey("deploy", None, None, private_file=Path("/k"))
    assert auth.find_agent([private]) == auth.Found(None)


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


def test_a_key_missing_from_1password_points_at_its_agent_toml(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    first, second = agents(("your SSH agent", []), ("1Password", []))
    with first, second:
        text = auth.explain(auth.find_agent([key(b"a")]))
    assert "serves only the vaults its agent.toml lists" in text
    assert str(tmp_path / "1Password/ssh/agent.toml") in text
    first, second = agents(("your SSH agent", []))
    with first, second:
        text = auth.explain(auth.find_agent([key(b"a")]))
    assert "agent.toml" not in text
