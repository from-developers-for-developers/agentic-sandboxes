# SPDX-License-Identifier: GPL-3.0-or-later
"""agent.env, sandbox.memory and sandbox.mounts: the named settings agbox
turns into compose itself, in place of agbox.local.yaml's `compose:`."""

from __future__ import annotations

import dataclasses
import json
import os
import re
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import config as cfg
from agentic_sandboxes import generate
from agentic_sandboxes.agents import CLAUDE
from tests.helpers import commit, edit_config, project


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return commit(project(tmp_path))


@pytest.fixture(autouse=True)
def temporary_folders_allowed() -> Iterator[None]:
    """The tests' folders are in /tmp (on macOS /private): not refused here,
    every other system folder still is."""
    allowed = tuple(
        f for f in cfg.SYSTEM_REFUSED if f not in ("/tmp", "/private", "/var")
    )
    with mock.patch.object(cfg, "SYSTEM_REFUSED", allowed):
        yield


def local(root: Path, text: str) -> None:
    (root / cfg.OVERRIDE_NAME).write_text(text)


def service(config: cfg.Config, memory: int | None = None) -> dict[str, Any]:
    path = generate.write_all(
        config, CLAUDE, None, networks=[], git_identity={}, memory=memory
    )
    document = yaml.safe_load(path.read_text())
    return dict(document["services"]["claude"])


# ---- agent.env


def test_agent_env_from_both_files_yours_winning_by_name(root: Path) -> None:
    edit_config(root, "  env: {}\n", "  env:\n    APP_ENV: testing\n    A: '1'\n")
    local(root, "agent:\n  env:\n    APP_ENV: local\n    B: two\n")
    config = cfg.load(root)
    assert config.environment == {"APP_ENV": "local", "A": "1", "B": "two"}
    environment = service(config)["environment"]
    assert environment["AGBOX"] == "1"
    # Never the container's environment (root's set-up and the proxy read
    # it): the agent's managed settings alone.
    assert not set(environment) & {"APP_ENV", "A", "B"}
    managed = generate.managed_files(config, CLAUDE)
    assert managed is not None
    settings = json.loads(managed[2]["managed-settings.json"])
    assert settings["env"] == {"APP_ENV": "local", "A": "1", "B": "two"}


def test_agent_env_refused_for_an_agent_without_settings_env(root: Path) -> None:
    edit_config(root, "  env: {}\n", "  env:\n    APP_ENV: testing\n")
    bare = dataclasses.replace(CLAUDE, settings_env=None)
    with (
        mock.patch.dict(cfg.AGENTS, {CLAUDE.name: bare}),
        pytest.raises(cfg.ConfigError, match="agent.env can't reach claude"),
    ):
        cfg.load(root)


@pytest.mark.parametrize(
    "name",
    [
        "AGBOX",
        "AGBOX_OUTBOUND",
        "agbox_host_ports",
        "HTTP_PROXY",
        "https_proxy",
        "No_Proxy",
        "ALL_PROXY",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_API_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CONFIG_DIR",
        "DISABLE_AUTOUPDATER",  # set for Claude by agbox
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_COUNT",
        "GIT_SSH_COMMAND",
        "GIT_PROXY_COMMAND",
        "GIT_ASKPASS",
        "GIT_AUTHOR_NAME",
        "SSH_AUTH_SOCK",
        "LD_PRELOAD",
        "PYTHONPATH",
        "PATH",
        "HOME",
        "BASH_ENV",
        "BASHOPTS",
        "SHELLOPTS",
        "PS4",
        "BASH_FUNC_foo",
        "XTABLES_LIBDIR",
        "IPTABLES_LIB_DIR",
        "OPENSSL_CONF",
        "openssl_modules",
        "GCONV_PATH",
        "LOCPATH",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PERL5LIB",
        "PERL5OPT",
        "RUBYOPT",
        "RUBYLIB",
        "GEM_HOME",
        "TERM",
        "WW_SIDE",
        "1ST",
        "A-B",
    ],
)
def test_agent_env_refuses_what_agbox_sets_or_steers_the_sandbox(
    root: Path, name: str
) -> None:
    edit_config(root, "  env: {}\n", f"  env:\n    {name}: x\n")
    with pytest.raises(cfg.ConfigError, match=f"agent.env: `{re.escape(name)}`"):
        cfg.load(root)
    edit_config(root, f"  env:\n    {name}: x\n", "  env: {}\n")
    local(root, f"agent:\n  env:\n    {name}: x\n")
    with pytest.raises(cfg.ConfigError, match=re.escape(cfg.OVERRIDE_NAME)):
        cfg.load(root)


def test_agent_env_values_are_texts(root: Path) -> None:
    edit_config(root, "  env: {}\n", "  env:\n    PORT: 8080\n")
    with pytest.raises(cfg.ConfigError, match="must be a text"):
        cfg.load(root)
    edit_config(root, "    PORT: 8080\n", "    PORT: '8080'\n")
    assert cfg.load(root).environment == {"PORT": "8080"}


# ---- sandbox.memory


def test_sandbox_memory_replaces_the_default_share(root: Path) -> None:
    assert service(cfg.load(root), memory=8 * 2**30)["mem_limit"] == "6144m"
    local(root, "sandbox:\n  memory: 16G\n")
    config = cfg.load(root)
    assert config.memory == "16g"
    assert service(config, memory=8 * 2**30)["mem_limit"] == "16g"
    assert service(config)["mem_limit"] == "16g"


@pytest.mark.parametrize("value", ["16", "0g", "1.5g", "16gb", "lots", "8"])
def test_sandbox_memory_must_be_a_size(root: Path, value: str) -> None:
    local(root, f"sandbox:\n  memory: {value}\n")
    with pytest.raises(cfg.ConfigError, match="sandbox.memory"):
        cfg.load(root)


@pytest.mark.parametrize("key", ["memory: 8g", "mounts: [/opt/x]"])
def test_this_machines_settings_are_refused_in_agbox_yaml(root: Path, key: str) -> None:
    edit_config(root, "sandbox:\n", f"sandbox:\n  {key}\n")
    with pytest.raises(cfg.ConfigError, match=f"belong.*in {cfg.OVERRIDE_NAME}"):
        cfg.load(root)


# ---- sandbox.mounts


def test_a_mount_is_read_only_at_its_own_path(root: Path, tmp_path: Path) -> None:
    shared = tmp_path / "shared-lib"
    shared.mkdir()
    local(root, f"sandbox:\n  mounts:\n    - {shared}\n    - {shared}/\n")
    config = cfg.load(root)
    assert config.mounts == [shared]
    assert {
        "type": "bind",
        "source": str(shared),
        "target": str(shared),
        "read_only": True,
    } in service(config)["volumes"]


def test_a_mount_under_home_may_be_written_with_a_tilde(root: Path) -> None:
    (Path.home() / "Projects" / "lib").mkdir(parents=True)
    local(root, "sandbox:\n  mounts: [~/Projects/lib]\n")
    assert cfg.load(root).mounts == [Path.home() / "Projects" / "lib"]


def _refused(root: Path, entry: str, message: str) -> None:
    local(root, f"sandbox:\n  mounts:\n    - {entry!r}\n")
    with pytest.raises(cfg.ConfigError, match=message):
        cfg.load(root)


def test_mounts_refuse_relative_missing_and_dotted_paths(
    root: Path, tmp_path: Path
) -> None:
    _refused(root, "shared-lib", "not an absolute path")
    _refused(root, str(tmp_path / "nowhere"), "no such file")
    (tmp_path / "a").mkdir()
    _refused(root, f"{tmp_path}/a/../a", r"\.\.")


def test_mounts_refuse_links_the_path_or_a_parent(root: Path, tmp_path: Path) -> None:
    real = tmp_path / "real"
    (real / "inside").mkdir(parents=True)
    (tmp_path / "link").symlink_to(real)
    _refused(root, str(tmp_path / "link"), "is a link")
    _refused(root, str(tmp_path / "link" / "inside"), "is a link")


@pytest.mark.parametrize(
    "where",
    [
        "~",
        "~/..",
        "/",
        "~/.ssh",
        "~/.config/gh",
        "~/.aws",
        "~/.gnupg",
        "~/.docker/run",
        "~/.kube",
        "~/Library/Keychains",
        "~/.orbstack/run",
    ],
)
def test_mounts_refuse_home_and_its_secrets(root: Path, where: str) -> None:
    path = Path(os.path.normpath(Path(where).expanduser()))
    path.mkdir(parents=True, exist_ok=True)
    local(root, f"sandbox:\n  mounts:\n    - {str(path)!r}\n")
    with pytest.raises(cfg.ConfigError, match="sandbox.mounts"):
        cfg.load(root)


@pytest.mark.parametrize(
    "where", ["~/.SSH", "~/.Config/gh", "~/LIBRARY/Keychains", "~/.Aws"]
)
def test_mounts_refuse_home_secrets_in_any_letter_case(root: Path, where: str) -> None:
    # On a disk that ignores case (macOS's) these are ~/.ssh and the rest;
    # here they are folders of their own, refused all the same.
    path = Path(where).expanduser()
    path.mkdir(parents=True)
    _refused(root, str(path), "which holds keys, credentials or settings")


def test_mounts_refuse_home_and_clones_in_another_spelling(root: Path) -> None:
    home = Path.home()
    other = home.with_name(home.name.upper())  # /USERS/ME for /Users/me
    other.mkdir(exist_ok=True)  # there already on a disk that ignores case
    _refused(root, str(other), "your home folder")
    clone = root.with_name(root.name.upper())
    clone.mkdir(exist_ok=True)
    _refused(root, str(clone), "a folder the sandbox clones")


def test_mounts_compare_real_paths(root: Path, tmp_path: Path) -> None:
    # Your home reached through a link: its .ssh by its real path is
    # refused all the same.
    real = tmp_path / "real-home"
    (real / ".ssh").mkdir(parents=True)
    linked = tmp_path / "linked-home"
    linked.symlink_to(real)
    with mock.patch.dict(os.environ, {"HOME": str(linked)}):
        _refused(root, str(real / ".ssh"), "inside ~/.ssh")
        _refused(root, str(real), "your home folder")


def test_mounts_refuse_system_folders(root: Path) -> None:
    _refused(root, "/dev", "a folder of the system")
    _refused(root, "/etc", "a folder of the system|is a link")  # a link on macOS
    _refused(root, "/usr/bin", "a folder of the system")


def test_mounts_refuse_agbox_and_dockers_own(
    root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg.cache_dir().mkdir(parents=True, exist_ok=True)
    _refused(root, str(cfg.cache_dir()), "agbox's or Docker's own")
    _refused(root, str(cfg.cache_dir().parent), "agbox's or Docker's own")
    sockets = tmp_path / "s"
    sockets.mkdir()
    # By its name alone: macOS takes no socket path as long as a test's folder.
    monkeypatch.chdir(sockets)
    with socket.socket(socket.AF_UNIX) as listening:
        listening.bind("docker.sock")
        _refused(root, str(sockets / "docker.sock"), "a socket")
    with mock.patch.dict(os.environ, {"DOCKER_HOST": f"unix://{sockets}/d.sock"}):
        _refused(root, str(sockets), "agbox's or Docker's own")


def test_mounts_refuse_a_folder_the_sandbox_clones(root: Path) -> None:
    (root / "src").mkdir()
    _refused(root, str(root), "a folder the sandbox clones")
    _refused(root, str(root / "src"), "a folder the sandbox clones")
    _refused(root, str(root.parent), "sandbox.mounts")  # holds your home too


def test_a_mount_change_needs_approval(root: Path, tmp_path: Path) -> None:
    from agentic_sandboxes import approval

    approval.approve(cfg.load(root))
    (tmp_path / "lib").mkdir()
    local(root, f"sandbox:\n  mounts: [{tmp_path / 'lib'}]\n")
    with pytest.raises(cfg.ConfigError, match="agbox approve"):
        approval.check(cfg.load(root), interactive=False)


# ---- compose: is gone


def test_a_compose_section_is_refused_naming_what_maps(root: Path) -> None:
    local(
        root,
        "compose:\n  services:\n    claude:\n"
        "      environment: {APP_ENV: testing, AGBOX_OUTBOUND: open}\n"
        "      mem_limit: 16g\n      privileged: true\n",
    )
    with pytest.raises(cfg.ConfigError) as error:
        cfg.load(root)
    message = str(error.value)
    assert "`compose:` is gone" in message
    assert "services.claude.environment.APP_ENV -> agent.env" in message
    assert "services.claude.mem_limit: 16g -> sandbox.memory" in message
    assert "services.claude.privileged: left out" in message
    assert "AGBOX_OUTBOUND: left out" in message


def test_migrate_local_moves_what_maps_and_drops_the_rest(tmp_path: Path) -> None:
    lib = tmp_path / "lib"
    lib.mkdir()
    text = (
        "git: {identity: {name: Bot}}\n"
        "compose:\n  services:\n    claude:\n"
        "      environment: [APP_ENV=testing, FROM_HOST, HTTP_PROXY=x]\n"
        "      mem_limit: 8g\n"
        "      cap_drop: !reset []\n"
        "      volumes:\n"
        f"        - {lib}:{lib}:ro\n"
        f"        - {{type: bind, source: {lib}, target: /x, read_only: true}}\n"
        "        - /:/host\n"
        "  networks: {x: {}}\n"
    )
    migrated, notes = cfg.migrate_local(text)
    assert yaml.safe_load(migrated or "") == {
        "git": {"identity": {"name": "Bot"}},
        "agent": {"env": {"APP_ENV": "testing"}},
        "sandbox": {"memory": "8g", "mounts": [str(lib)]},
    }
    left_out = [note for note in notes if "left out" in note]
    assert len(left_out) == 6  # FROM_HOST, HTTP_PROXY, cap_drop, 2 volumes, networks
    assert cfg.migrate_local("git: {}\n") == ("git: {}\n", [])


def test_migrate_local_takes_a_file_from_before_compose_too() -> None:
    migrated, notes = cfg.migrate_local("services:\n  claude:\n    mem_limit: 4g\n")
    assert yaml.safe_load(migrated or "") == {"sandbox": {"memory": "4g"}}
    assert notes == ["services.claude.mem_limit: 4g -> sandbox.memory"]
