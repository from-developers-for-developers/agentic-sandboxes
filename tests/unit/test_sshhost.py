# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import generate, sshhost
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.errors import AgboxError
from tests.helpers import commit, project

pytestmark = pytest.mark.skipif(
    not shutil.which("ssh-keygen"), reason="needs OpenSSH's ssh-keygen"
)


@pytest.fixture(autouse=True)
def home(tmp_path: Path) -> Iterator[Path]:
    """A home of its own, for ~/.ssh/config."""
    folder = tmp_path / "home"
    folder.mkdir()
    with mock.patch.dict(os.environ, {"HOME": str(folder)}):
        yield folder


def test_enabling_names_the_folder_and_sets_up_ssh(tmp_path: Path, home: Path) -> None:
    root = project(tmp_path, "My App")
    name = sshhost.enable(cfg.find(root), cfg.SSH_APP_LOGIN)
    assert name == "agbox-my-app"
    assert sshhost.lookup(name) == (root, cfg.SSH_APP_LOGIN)
    assert cfg.find(root).ssh == cfg.SSH_APP_LOGIN
    lines = (home / ".ssh" / "config").read_text().splitlines()
    assert lines[1] == f'Include "{sshhost.client_config()}"'
    block = sshhost.client_config().read_text()
    # One exact name per block: a host of yours is never caught by agbox's.
    assert "\nHost agbox-my-app\n" in block
    assert "*" not in block
    assert "%n" not in block
    proxy = next(x for x in block.splitlines() if "ProxyCommand" in x)
    assert "main(['ssh-connect', 'agbox-my-app'])" in shlex.split(proxy)[-1]
    for setting in ("IdentityAgent none", "ForwardAgent no", "ClearAllForwardings yes"):
        assert setting in block
    assert sshhost.client_key().is_file()


def test_the_gateway_makes_no_client_key(tmp_path: Path) -> None:
    sshhost.enable(cfg.find(project(tmp_path)), cfg.SSH_GATEWAY)
    assert not sshhost.client_key().exists()
    # Its own host key, now: not at a first connection, of which an app
    # opens several at once.
    assert sshhost.gateway_host_key().is_file()
    assert "IdentityFile none" in sshhost.client_config().read_text()


def test_the_proxy_command_runs_python_isolated(tmp_path: Path) -> None:
    """A `yaml.py` or `agentic_sandboxes/` in the folder ssh starts in, or a
    PYTHONPATH, is never what runs (python -m would import them)."""
    words = shlex.split(sshhost.proxy_command("agbox-x", "/opt/docker/bin", {}))
    assert words[:3] == [sys.executable, "-I", "-c"]
    assert "-m" not in words
    assert "PYTHONPATH" not in words[3]
    assert "'/opt/docker/bin' + os.pathsep" in words[3]
    planted = tmp_path / "planted"
    (planted / "agentic_sandboxes").mkdir(parents=True)
    (planted / "agentic_sandboxes" / "__init__.py").write_text("raise SystemExit(99)")
    (planted / "yaml.py").write_text("raise SystemExit(98)")
    code = words[3].replace("sys.exit(main(", "print(main.__module__, (")
    result = subprocess.run(
        [*words[:3], code],
        cwd=planted,
        env={**os.environ, "PYTHONPATH": str(planted)},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("agentic_sandboxes.cli.main ")


def test_a_path_with_a_quote_is_refused(tmp_path: Path) -> None:
    with (
        mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp_path / 'x"y')}),
        pytest.raises(AgboxError, match="can't go"),
    ):
        sshhost.enable(cfg.find(project(tmp_path)), cfg.SSH_APP_LOGIN)


def test_a_damaged_registry_is_never_overwritten(tmp_path: Path) -> None:
    config = cfg.find(project(tmp_path))
    cfg.ssh_hosts_file().parent.mkdir(parents=True)
    cfg.ssh_hosts_file().write_text('{"agbox-other": {"root": 1}}')
    with pytest.raises(cfg.ConfigError, match="fix or remove"):
        sshhost.enable(config, cfg.SSH_APP_LOGIN)
    assert cfg.ssh_hosts_file().read_text() == '{"agbox-other": {"root": 1}}'
    assert cfg.ssh_hosts() == {}  # reading for a start: nothing reachable
    cfg.ssh_hosts_file().write_text("not json")
    with pytest.raises(cfg.ConfigError, match="can't be read"):
        sshhost.enable(config, cfg.SSH_APP_LOGIN)


def test_a_gone_folder_is_named_and_forgotten(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = cfg.find(project(tmp_path / "a", "one"))
    b = cfg.find(project(tmp_path / "b", "two"))
    sshhost.enable(a, cfg.SSH_APP_LOGIN)
    sshhost.enable(b, cfg.SSH_APP_LOGIN)
    shutil.rmtree(a.root)
    with pytest.raises(AgboxError, match="moved or removed"):
        sshhost.lookup("agbox-one")
    assert sshhost.disable(b) == ("agbox-two", ["agbox-one"])
    assert cfg.ssh_hosts() == {}


def test_your_line_endings_stay(tmp_path: Path, home: Path) -> None:
    (home / ".ssh").mkdir()
    own = b"Host x\r\n  User me\r\n\r\nHost y\r\n"
    (home / ".ssh" / "config").write_bytes(own)
    config = cfg.find(project(tmp_path))
    sshhost.enable(config, cfg.SSH_APP_LOGIN)
    sshhost.disable(config)
    assert (home / ".ssh" / "config").read_bytes() == own


def test_a_failing_ssh_keygen_changes_nothing(tmp_path: Path, home: Path) -> None:
    failed = subprocess.CompletedProcess([], 1, "", "no entropy")
    with (
        mock.patch("subprocess.run", return_value=failed),
        pytest.raises(AgboxError, match="no entropy"),
    ):
        sshhost.enable(cfg.find(project(tmp_path)), cfg.SSH_APP_LOGIN)
    assert not (home / ".ssh" / "config").exists()
    assert cfg.ssh_hosts() == {}


def test_the_include_comes_before_your_own_settings(tmp_path: Path, home: Path) -> None:
    (home / ".ssh").mkdir()
    own = "Host *\n  IdentityAgent ~/vault.sock\n"
    (home / ".ssh" / "config").write_text(own)
    root = project(tmp_path)
    sshhost.enable(cfg.find(root), cfg.SSH_APP_LOGIN)
    sshhost.enable(cfg.find(root), cfg.SSH_GATEWAY)  # again: still one Include
    text = (home / ".ssh" / "config").read_text()
    assert text.startswith(sshhost.include_note())
    assert text.count("Include ") == 1
    assert text.endswith(own)
    assert sshhost.lookup("agbox-project")[1] == cfg.SSH_GATEWAY


def test_a_linked_ssh_config_stays_a_link(tmp_path: Path, home: Path) -> None:
    dotfiles = tmp_path / "dotfiles"
    dotfiles.mkdir()
    (dotfiles / "ssh_config").write_text("Host x\n")
    (home / ".ssh").mkdir()
    (home / ".ssh" / "config").symlink_to(dotfiles / "ssh_config")
    sshhost.enable(cfg.find(project(tmp_path)), cfg.SSH_APP_LOGIN)
    assert (home / ".ssh" / "config").is_symlink()
    assert "Include " in (dotfiles / "ssh_config").read_text()


def test_two_folders_of_one_name_get_two_names(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    first = sshhost.enable(cfg.find(project(tmp_path / "a", "app")), cfg.SSH_APP_LOGIN)
    second = sshhost.enable(cfg.find(project(tmp_path / "b", "app")), cfg.SSH_APP_LOGIN)
    assert first == "agbox-app"
    assert second.startswith("agbox-app-")
    assert sshhost.NAME.fullmatch(second)


def test_disabling_the_last_folder_takes_agbox_out_of_ssh(
    tmp_path: Path, home: Path
) -> None:
    (home / ".ssh").mkdir()
    (home / ".ssh" / "config").write_text("Host x\n  User me\n")
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = cfg.find(project(tmp_path / "a", "one"))
    b = cfg.find(project(tmp_path / "b", "two"))
    sshhost.enable(a, cfg.SSH_APP_LOGIN)
    sshhost.enable(b, cfg.SSH_APP_LOGIN)
    assert sshhost.disable(a) == ("agbox-one", [])
    assert "Include " in (home / ".ssh" / "config").read_text()
    assert sshhost.disable(b) == ("agbox-two", [])
    assert sshhost.disable(b) == (None, [])
    assert (home / ".ssh" / "config").read_text() == "Host x\n  User me\n"
    assert not sshhost.client_config().exists()
    assert cfg.find(a.root).ssh is None


@pytest.mark.parametrize(
    "name", ["agbox-", "other", "agbox-x;rm", "agbox-A", "-agbox-x"]
)
def test_only_agbox_names_are_looked_up(name: str) -> None:
    with pytest.raises(AgboxError, match="not a host name"):
        sshhost.lookup(name)


def test_an_unknown_name_says_what_to_run() -> None:
    with pytest.raises(AgboxError, match="agbox enable ssh"):
        sshhost.lookup("agbox-nothing")


def test_a_percent_in_a_path_reaches_ssh_as_itself() -> None:
    with mock.patch("sys.executable", "/opt/py%d/bin/python"):
        command = sshhost.proxy_command("agbox-x", "/opt/do%cker", {})
    assert command.startswith("/opt/py%%d/bin/python -I -c ")
    assert "/opt/do%%cker" in command
    assert "%" not in command.replace("%%", "")


def test_global_settings_are_refused(tmp_path: Path) -> None:
    config = cfg.find(project(tmp_path))
    with (
        mock.patch.object(cfg.Config, "is_global", new=True),
        pytest.raises(AgboxError, match="global"),
    ):
        sshhost.enable(config, cfg.SSH_APP_LOGIN)


def test_the_image_gets_sshd_only_when_enabled(tmp_path: Path) -> None:
    root = project(tmp_path)
    claude = AGENTS["claude"]
    plain, plain_digest = generate.dockerfile(cfg.find(root), claude, "debian")
    assert "openssh-server" not in plain
    sshhost.enable(cfg.find(root), cfg.SSH_APP_LOGIN)
    text, digest = generate.dockerfile(cfg.find(root), claude, "debian")
    assert "openssh-server" in text
    assert "ForceCommand python3 -I /usr/local/bin/agbox-ssh-session" in text
    assert "AllowTcpForwarding no" in text
    assert "DisableForwarding yes" in text
    assert "/run/sshd" in text
    assert digest != plain_digest


def test_app_login_mounts_your_ssh_key_and_the_gateway_does_not(
    tmp_path: Path,
) -> None:
    root = commit(project(tmp_path))
    claude = AGENTS["claude"]
    sshhost.enable(cfg.find(root), cfg.SSH_APP_LOGIN)
    config = cfg.find(root)
    text = generate.compose_yaml(config, claude, [], {})
    assert generate.SSH_AUTHORIZED_TARGET in text
    assert str(generate.ssh_authorized_file(config)) in text
    assert str(sshhost.folder()) not in text
    public = sshhost.client_public_key()
    generate.write_all(config, claude, None, [], ssh_client_key=public)
    assert generate.ssh_authorized_file(config).read_text() == public
    sshhost.client_key().with_suffix(".pub").unlink()
    with pytest.raises(AgboxError, match="enable ssh --app-login"):
        sshhost.client_public_key()
    sshhost.enable(cfg.find(root), cfg.SSH_GATEWAY)
    text = generate.compose_yaml(cfg.find(root), claude, [], {})
    assert generate.SSH_AUTHORIZED_TARGET not in text


def test_managed_settings_put_the_placeholder_back_for_ssh_apps(
    tmp_path: Path,
) -> None:
    root = project(tmp_path)
    claude = AGENTS["claude"]
    assert claude.credential is not None
    token, key = claude.credential.kinds
    assert "env" not in generate.agent_settings(cfg.find(root), claude, token)
    sshhost.enable(cfg.find(root), cfg.SSH_GATEWAY)
    env = generate.agent_settings(cfg.find(root), claude, token)["env"]
    assert env == {
        "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{generate.CREDENTIAL_PORT}",
        "CLAUDE_CODE_OAUTH_TOKEN": token.placeholder,
    }
    # An API key stored: its variable alone gets a placeholder.
    env = generate.agent_settings(cfg.find(root), claude, key)["env"]
    assert env == {
        "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{generate.CREDENTIAL_PORT}",
        "ANTHROPIC_API_KEY": key.placeholder,
    }


def test_what_agbox_writes_is_yours_alone(tmp_path: Path) -> None:
    sshhost.enable(cfg.find(project(tmp_path)), cfg.SSH_GATEWAY)
    assert sshhost.folder().stat().st_mode & 0o777 == 0o700
    for path in (cfg.ssh_hosts_file(), sshhost.client_config()):
        assert path.stat().st_mode & 0o777 == 0o600
    assert sshhost.gateway_host_key().stat().st_mode & 0o777 == 0o600


def test_your_host_star_adds_no_command_or_terminal(tmp_path: Path, home: Path) -> None:
    if not shutil.which("ssh"):
        pytest.skip("needs OpenSSH's client")
    sshhost.enable(cfg.find(project(tmp_path)), cfg.SSH_GATEWAY)
    with (home / ".ssh" / "config").open("a") as config:
        config.write("Host *\n  RemoteCommand tmux\n  RequestTTY force\n")
    shown = subprocess.run(
        ["ssh", "-G", "-F", str(home / ".ssh" / "config"), "agbox-project"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.lower()
    assert "remotecommand tmux" not in shown
    assert "requesttty force" not in shown
    assert "identityagent none" in shown


@pytest.mark.parametrize(
    "variable, value",
    [("XDG_CONFIG_HOME", "/tmp/x%y"), ("XDG_CONFIG_HOME", "/tmp/x*")],
)
def test_a_path_ssh_would_expand_is_refused(
    tmp_path: Path, variable: str, value: str
) -> None:
    config = cfg.find(project(tmp_path))
    with (
        mock.patch.dict(os.environ, {variable: value}),
        pytest.raises(AgboxError, match="can't go"),
    ):
        sshhost.enable(config, cfg.SSH_GATEWAY)


def test_a_python_path_with_quotes_is_refused(tmp_path: Path) -> None:
    config = cfg.find(project(tmp_path))
    with (
        mock.patch("sys.executable", '/opt/it\'s "here"/python'),
        pytest.raises(AgboxError, match="can't go"),
    ):
        sshhost.enable(config, cfg.SSH_GATEWAY)
    assert not sshhost.client_config().exists()


def test_an_unwritable_ssh_config_says_so_and_registers_nothing(
    tmp_path: Path, home: Path
) -> None:
    if os.geteuid() == 0:
        pytest.skip("root writes anyway")
    (home / ".ssh").mkdir(mode=0o500)
    try:
        with pytest.raises(AgboxError, match="can't be written"):
            sshhost.enable(cfg.find(project(tmp_path)), cfg.SSH_GATEWAY)
    finally:
        (home / ".ssh").chmod(0o700)
    assert cfg.ssh_hosts() == {}


def test_a_folder_on_an_unmounted_drive_is_kept(tmp_path: Path) -> None:
    (tmp_path / "drive" / "a").mkdir(parents=True)
    (tmp_path / "b").mkdir()
    a = cfg.find(project(tmp_path / "drive" / "a", "one"))
    b = cfg.find(project(tmp_path / "b", "two"))
    sshhost.enable(a, cfg.SSH_GATEWAY)
    sshhost.enable(b, cfg.SSH_GATEWAY)
    shutil.rmtree(tmp_path / "drive")  # as if unmounted: its parent is gone
    assert sshhost.disable(b) == ("agbox-two", [])
    assert "agbox-one" in cfg.ssh_hosts()


def test_settings_from_your_shell_reach_that_folder_s_connections(
    tmp_path: Path,
) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = cfg.find(project(tmp_path / "a", "one"))
    b = cfg.find(project(tmp_path / "b", "two"))
    with mock.patch.dict(os.environ, {"DOCKER_CONTEXT": "colima"}):
        sshhost.enable(a, cfg.SSH_GATEWAY)
    with mock.patch.dict(os.environ, {"DOCKER_CONTEXT": "desktop-linux"}):
        sshhost.enable(b, cfg.SSH_GATEWAY)
    commands = {
        line.split()[1]: shlex.split(proxy)[-1]
        for line, proxy in zip(
            *[
                iter(
                    x.strip()
                    for x in sshhost.client_config().read_text().splitlines()
                    if x.startswith("Host ") or "ProxyCommand" in x
                )
            ]
            * 2,
            strict=True,
        )
    }
    one, two = commands["agbox-one"], commands["agbox-two"]
    # Each keeps what its own `agbox enable ssh` found.
    assert "'DOCKER_CONTEXT': 'colima'" in one
    assert "'DOCKER_CONTEXT': 'desktop-linux'" in two


def test_a_docker_host_with_a_password_is_refused(tmp_path: Path) -> None:
    config = cfg.find(project(tmp_path))
    with (
        mock.patch.dict(os.environ, {"DOCKER_HOST": "tcp://me:secret@box:2376"}),
        pytest.raises(AgboxError, match="password"),
    ):
        sshhost.enable(config, cfg.SSH_GATEWAY)
    assert cfg.ssh_hosts() == {}


def test_a_config_ssh_rejects_never_replaces_the_one_in_use(tmp_path: Path) -> None:
    if not shutil.which("ssh"):
        pytest.skip("needs OpenSSH's client")
    config = cfg.find(project(tmp_path))
    sshhost.enable(config, cfg.SSH_GATEWAY)
    before = sshhost.client_config().read_text()
    broken = mock.patch.object(
        sshhost, "client_config_text", return_value="Host x\n  NoSuchOption yes\n"
    )
    with broken, pytest.raises(AgboxError, match="nothing was changed"):
        sshhost.enable(config, cfg.SSH_GATEWAY)
    assert sshhost.client_config().read_text() == before


def test_the_session_script_is_part_of_the_image_recipe(tmp_path: Path) -> None:
    root = project(tmp_path)
    sshhost.enable(cfg.find(root), cfg.SSH_GATEWAY)
    claude = AGENTS["claude"]
    _, digest = generate.dockerfile(cfg.find(root), claude, "debian")
    with mock.patch.object(generate, "SSH_SESSION_PY", "changed"):
        _, changed = generate.dockerfile(cfg.find(root), claude, "debian")
    assert digest != changed


def test_the_two_paramiko_pins_agree() -> None:
    """pyproject's development pin and the gateway's fetched one."""
    repo = Path(__file__).resolve().parents[2]
    pyproject = (repo / "pyproject.toml").read_text()
    requirements = (
        repo / "src" / "agentic_sandboxes" / "assets" / "ssh-requirements.txt"
    ).read_text()
    pin = re.search(r"^paramiko==(\S+)", requirements, re.MULTILINE)
    assert pin is not None
    assert f'"paramiko=={pin.group(1)}"' in pyproject
