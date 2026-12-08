# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import docker, generate
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import initialization
from tests.helpers import edit_config, project


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return project(tmp_path)


def test_template_loads_with_defaults(root: Path) -> None:
    config = cfg.load(root)
    assert (config.agents, config.default_agent) == (["claude"], "claude")
    assert config.image is None
    assert ".env" in config.hidden
    assert config.outbound == "strict"


def test_add_agent_keeps_comments(root: Path) -> None:
    with mock.patch.dict(cfg.AGENTS, {"codex": CLAUDE}):  # a second agent
        assert cfg.add_agent(root, "codex")
        assert not cfg.add_agent(root, "codex")
    text = (root / cfg.CONFIG_NAME).read_text()
    assert "  use: [claude, codex]" in text
    assert "# Base image." in text


def test_unknown_setting_is_refused(tmp_path: Path) -> None:
    (tmp_path / cfg.CONFIG_NAME).write_text("agent:\n  use: [claude]\nimgae: x\n")
    with pytest.raises(cfg.ConfigError):
        cfg.load(tmp_path)


def test_old_override_name_is_refused(root: Path) -> None:
    (root / "agbox.override.yaml").write_text("services: {}\n")
    with pytest.raises(cfg.ConfigError):
        cfg.load(root)


def test_root_is_found_from_a_subfolder(root: Path) -> None:
    (root / "a" / "b").mkdir(parents=True)
    assert cfg.find_root(root / "a" / "b") == root


def test_replace_is_read_from_config(root: Path) -> None:
    edit_config(root, "replace: {}", "replace:\n    .env: .env.agbox")
    assert cfg.load(root).replace == {".env": ".env.agbox"}


def test_services_and_host_access_are_read_from_config(root: Path) -> None:
    edit_config(root, "services: []", "services: [mysql, redis]")
    edit_config(root, "host_access: false", "host_access: true")
    config = cfg.load(root)
    assert (config.services, config.host_access) == (["mysql", "redis"], True)


def test_outbound_must_be_strict_or_open(root: Path) -> None:
    edit_config(root, "outbound: strict", "outbound: wide")
    with pytest.raises(cfg.ConfigError):
        cfg.load(root)


def test_agent_settings_for_unknown_agents_are_refused(root: Path) -> None:
    edit_config(root, "settings: {}", "settings:\n    nope: {a: 1}")
    with pytest.raises(cfg.ConfigError):
        cfg.load(root)


def test_host_value_names_must_be_variable_names(root: Path) -> None:
    edit_config(root, "host_values: {}", "host_values:\n    bad-name: echo x")
    with pytest.raises(cfg.ConfigError):
        cfg.load(root)


def test_without_any_settings_it_says_how_to_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    folder = home / "notes"
    folder.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    with pytest.raises(cfg.ConfigError, match="--global"):
        cfg.find(folder)


def test_a_broken_folder_agbox_yaml_is_reported_not_replaced_by_global(
    root: Path,
) -> None:
    cfg.global_dir().mkdir(parents=True)
    cfg.create(cfg.global_dir(), "claude")
    edit_config(root, "outbound: strict", "outbund: strict")
    with pytest.raises(cfg.ConfigError, match="outbund"):
        cfg.find(root)


@pytest.mark.parametrize("where", ["home", "parent of home"])
def test_settings_in_home_or_above_are_refused(tmp_path: Path, where: str) -> None:
    home = tmp_path / "users" / "me"
    project_dir = home / "code" / "app"
    project_dir.mkdir(parents=True)
    folder = home if where == "home" else home.parent
    cfg.create(folder, "claude")
    with (
        mock.patch.object(Path, "home", return_value=home),
        pytest.raises(cfg.ConfigError, match="holds too much"),
    ):
        cfg.find(project_dir)
    with (
        mock.patch.object(Path, "home", return_value=home),
        pytest.raises(cfg.ConfigError, match="holds too much"),
    ):
        initialization.init(folder)


def test_folders_with_the_same_name_get_different_names(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = cfg.load(project(tmp_path / "a", "app"))
    b = cfg.load(project(tmp_path / "b", "app"))
    assert a.folder_id != b.folder_id
    assert a.folder_id.startswith("app-")
    assert generate.project_name(a) != generate.project_name(b)
    assert docker.services_network(a) != docker.services_network(b)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("_scratch", "scratch"),
        ("My App!!", "my-app"),
        ("a__b--c", "a-b-c"),
        ("..", "project"),
    ],
)
def test_docker_names_follow_the_reference_grammar(name: str, expected: str) -> None:
    assert cfg.docker_name(name) == expected


def test_unknown_or_no_agents_are_refused(root: Path) -> None:
    edit_config(root, "use: [claude]", "use: [claude, clade]")
    with pytest.raises(cfg.ConfigError, match="agent.use: unknown agent"):
        cfg.load(root)
    edit_config(root, "use: [claude, clade]", "use: []")
    with pytest.raises(cfg.ConfigError, match="no agent configured"):
        cfg.load(root)


def test_the_first_agent_in_use_is_the_default(root: Path) -> None:
    with mock.patch.dict(cfg.AGENTS, {"codex": CLAUDE}):  # a second agent
        edit_config(root, "use: [claude]", "use: [codex, claude]")
        config = cfg.load(root)
    assert (config.agents, config.default_agent) == (["codex", "claude"], "codex")


def test_old_top_level_settings_say_where_they_moved(tmp_path: Path) -> None:
    (tmp_path / cfg.CONFIG_NAME).write_text(
        "agents: [claude]\ndefault_agent: claude\noutbound: open\nimage: x\n"
    )
    with pytest.raises(cfg.ConfigError) as error:
        cfg.load(tmp_path)
    message = str(error.value)
    assert "agent.use: [claude] (the first is the default)" in message
    assert "outbound -> security.outbound" in message
    assert "image -> sandbox.image" in message


def test_a_group_holds_only_its_own_settings(tmp_path: Path) -> None:
    (tmp_path / cfg.CONFIG_NAME).write_text(
        "agent:\n  use: [claude]\nsandbox:\n  outbound: open\n"
    )
    with pytest.raises(cfg.ConfigError, match="sandbox: unknown setting.*outbound"):
        cfg.load(tmp_path)
    (tmp_path / cfg.CONFIG_NAME).write_text("agent:\n  use: [claude]\nsecurity: [x]\n")
    with pytest.raises(cfg.ConfigError, match="`security` must be a mapping"):
        cfg.load(tmp_path)


def test_agent_login_is_sandbox_or_host(root: Path) -> None:
    assert cfg.load(root).agent_login == "sandbox"
    assert not cfg.load(root).login_on_host
    edit_config(root, "login: sandbox\n", "login: host\n")
    assert cfg.load(root).login_on_host
    edit_config(root, "login: host\n", "login: vault\n")
    with pytest.raises(cfg.ConfigError, match="must be `sandbox` or `host`"):
        cfg.load(root)


def test_the_old_name_says_what_to_write_instead(root: Path) -> None:
    (root / cfg.CONFIG_NAME).write_text(
        (root / cfg.CONFIG_NAME).read_text() + "agent_credentials: proxy\n"
    )
    with pytest.raises(cfg.ConfigError, match="now `login` under `agent`"):
        cfg.load(root)


def test_a_group_given_twice_is_refused_not_merged(root: Path) -> None:
    # YAML would keep the second `security:` and drop the first one's hidden.
    path = root / cfg.CONFIG_NAME
    path.write_text(path.read_text() + "security:\n  outbound: open\n")
    with pytest.raises(cfg.ConfigError, match="`security` is given twice"):
        cfg.load(root)


def test_add_agent_edits_only_the_agents_own_use_line(root: Path) -> None:
    edit_config(
        root,
        "  settings: {}\n",
        "  settings:\n    claude:\n      use: [x]\n",
    )
    with mock.patch.dict(cfg.AGENTS, {"codex": CLAUDE}):  # a second agent
        assert cfg.add_agent(root, "codex")
    text = (root / cfg.CONFIG_NAME).read_text()
    assert "      use: [x]\n" in text
    assert "\n  use: [claude, codex]\n" in text
