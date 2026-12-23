# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import re
from dataclasses import replace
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


def test_agbox_local_yaml_adds_replaces_and_switches_off_mcp_servers(
    root: Path,
) -> None:
    assert cfg.load(root).mcp_servers("claude") is None
    edit_config(
        root,
        "  mcp: {}\n",
        "  mcp:\n    claude:\n"
        "      docs: {type: http, url: 'https://docs.example.com/mcp'}\n"
        "      browser: {command: npx, args: ['@playwright/mcp']}\n"
        "      lint: {command: lint-mcp}\n",
    )
    (root / cfg.OVERRIDE_NAME).write_text(
        "agent:\n  mcp:\n    claude:\n"
        "      browser: null\n"
        "      lint: {command: lint-mcp, args: [--strict]}\n"
        "      notes: {command: notes-mcp}\n"
    )
    assert cfg.load(root).mcp_servers("claude") == {
        "docs": {"type": "http", "url": "https://docs.example.com/mcp"},
        "lint": {"command": "lint-mcp", "args": ["--strict"]},
        "notes": {"command": "notes-mcp"},
    }


@pytest.mark.parametrize(
    ("file", "mcp", "message"),
    [
        (cfg.CONFIG_NAME, "[docs]", "must map agent names"),
        (cfg.CONFIG_NAME, "{nope: {}}", "unknown agent nope"),
        (cfg.CONFIG_NAME, "{claude: [docs]}", "must map server names"),
        (cfg.CONFIG_NAME, "{claude: {docs: null}}", "agent.mcp.claude.docs must"),
        (cfg.CONFIG_NAME, "{claude: {docs: {type: http}}}", "a `url`"),
        (cfg.OVERRIDE_NAME, "{claude: {docs: {args: [x]}}}", "or null"),
        (cfg.CONFIG_NAME, "{claude: {'my docs': {command: c}}}", "'my docs' must"),
        (cfg.CONFIG_NAME, "{claude: {a.b: {command: c}}}", "'a.b' must"),
        (cfg.CONFIG_NAME, "{claude: null}", "({}: no servers)"),
        (cfg.OVERRIDE_NAME, "{claude: null}", "({}: no servers)"),
        (cfg.CONFIG_NAME, "{claude: {docs: {url: u}}}", "docs.type must be http"),
        (cfg.CONFIG_NAME, "{claude: {d: {type: ws, url: u}}}", "d.type must be"),
        (cfg.CONFIG_NAME, "{claude: {d: {command: c, type: http}}}", "be stdio"),
        (cfg.CONFIG_NAME, "{claude: {d: {type: http, url: u, header: {}}}}", "header"),
        (cfg.CONFIG_NAME, "{claude: {d: {command: c, url: u}}}", "command"),
        (cfg.CONFIG_NAME, "{claude: {d: {command: c, args: x}}}", "d.args must"),
        (cfg.CONFIG_NAME, "{claude: {d: {command: c, args: [1]}}}", "d.args must"),
        (cfg.CONFIG_NAME, "{claude: {d: {command: c, env: {S: 2024-01-01}}}}", "d.env"),
        (cfg.CONFIG_NAME, "{claude: {d: {command: c, env: {1: a, B: b}}}}", "d.env"),
        (
            cfg.OVERRIDE_NAME,
            "{claude: {d: {type: sse, url: u, headers: [x]}}}",
            "d.headers",
        ),
    ],
)
def test_malformed_mcp_servers_are_refused(
    root: Path, file: str, mcp: str, message: str
) -> None:
    if file == cfg.CONFIG_NAME:
        edit_config(root, "  mcp: {}\n", f"  mcp: {mcp}\n")
    else:
        (root / file).write_text(f"agent:\n  mcp: {mcp}\n")
    with pytest.raises(cfg.ConfigError, match=re.escape(message)):
        cfg.load(root)


def test_mcp_servers_of_an_agent_agbox_cant_give_them_are_refused(
    root: Path,
) -> None:
    edit_config(root, "  mcp: {}\n", "  mcp: {claude: {}}\n")
    with (
        mock.patch.dict(cfg.AGENTS, {"claude": replace(CLAUDE, managed_mcp=None)}),
        pytest.raises(cfg.ConfigError, match="can't set claude's MCP servers"),
    ):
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


@pytest.mark.parametrize(
    ("value", "says"),
    [
        ("sandbox", "`agent.login: sandbox` is gone.*`agbox token setup`.*API key"),
        ("host", "`agent.login` is no longer needed.*remove the line"),
        ("", "`agent.login` is no longer needed"),
    ],
)
@pytest.mark.parametrize("name", [cfg.CONFIG_NAME, cfg.OVERRIDE_NAME])
def test_agent_login_is_refused_with_what_to_do(
    root: Path, name: str, value: str, says: str
) -> None:
    shared = root / cfg.CONFIG_NAME
    assert "login:" not in shared.read_text()
    if name == cfg.CONFIG_NAME:
        edit_config(root, "agent:\n", f"agent:\n  login: {value}\n")
    else:
        (root / name).write_text(f"agent:\n  login: {value}\n")
    with pytest.raises(cfg.ConfigError, match=f"{name}: {says}"):
        cfg.load(root)


def test_the_old_name_says_what_to_write_instead(root: Path) -> None:
    (root / cfg.CONFIG_NAME).write_text(
        (root / cfg.CONFIG_NAME).read_text() + "agent_credentials: proxy\n"
    )
    with pytest.raises(cfg.ConfigError, match="`agent_credentials` is gone"):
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


def test_your_own_settings_in_agbox_local_yaml_win_one_by_one(root: Path) -> None:
    edit_config(root, "auth: {}\n", "auth:\n  deploy:\n    token: stored\n")
    edit_config(root, "  access: {}\n", "  access:\n    origin: deploy\n")
    (root / cfg.OVERRIDE_NAME).write_text(
        "auth:\n  deploy:\n    ssh: ~/.ssh/mine.pub\n"
        "git:\n  identity: {email: me@example.com}\n"
        "  access: {upstream: deploy}\n"
        "compose:\n  services: {claude: {mem_limit: 8g}}\n"
    )
    config = cfg.load(root)
    assert config.auth["deploy"].ssh == "~/.ssh/mine.pub"  # yours, by name
    assert config.git_access == {"origin": "deploy", "upstream": "deploy"}
    assert config.git_identity == {"email": "me@example.com"}


def test_a_shared_agbox_yaml_may_name_a_credential_only_yours_has(
    tmp_path: Path,
) -> None:
    root = (tmp_path / "app").resolve()
    root.mkdir()
    text = cfg.create(root, "claude")
    assert "auth:" not in text and "login:" not in text  # shared: none of yours
    edit_config(
        root,
        "  replace: {}\n",
        "  replace: {}\n\ngit:\n  access:\n    origin: deploy\n",
    )
    with pytest.raises(cfg.ConfigError, match="doesn't have"):
        cfg.load(root)
    (root / cfg.OVERRIDE_NAME).write_text("auth:\n  deploy:\n    token: stored\n")
    assert cfg.load(root).git_access == {"origin": "deploy"}


@pytest.mark.parametrize(
    ("local", "message"),
    [
        ("services:\n  claude: {mem_limit: 8g}\n", "now go under `compose:`"),
        ("sandbox:\n  image: x\n", "sandbox.image belong(s) in agbox.yaml"),
        ("agent:\n  use: [claude]\n", "agent.use belong(s) in agbox.yaml"),
        ("compose: [1]\n", "must be a mapping"),
        ("imgae: x\n", "unknown setting"),
    ],
)
def test_agbox_local_yaml_holds_only_your_own_settings_and_compose(
    root: Path, local: str, message: str
) -> None:
    (root / cfg.OVERRIDE_NAME).write_text(local)
    with pytest.raises(cfg.ConfigError, match=re.escape(message)):
        cfg.load(root)


def test_compose_part_keeps_compose_tags() -> None:
    text = (
        "agent: {login: host}\n"
        "compose:\n  services:\n    claude:\n      cap_drop: !reset []\n"
        "      ports: !override ['80:80']\n"
    )
    part = cfg.compose_part(text)
    assert part is not None
    assert "cap_drop: !reset []" in part and "!override" in part
    assert "login" not in part
    assert cfg.compose_part("agent: {login: host}\n") is None


def test_init_keeps_the_compose_section_as_written() -> None:
    text = (
        "auth: {}\ncompose:\n  # mine\n  services: {claude: {mem_limit: 8g}}\n\n# end\n"
    )
    assert cfg.compose_section(text) == (
        "compose:\n  # mine\n  services: {claude: {mem_limit: 8g}}"
    )
    old = "services:\n  claude:\n    mem_limit: 8g\n"  # from before compose:
    assert cfg.compose_section(old) == (
        "compose:\n  services:\n    claude:\n      mem_limit: 8g"
    )


@pytest.mark.parametrize(
    "text",
    [
        # A `compose:` line inside a quoted string: the file has no compose.
        'git:\n  identity:\n    name: "a\ncompose:\n  services:\n'
        '    claude:\n      privileged: true\n#"\n',
        # A compose the cut can't see.
        "{compose: {services: {claude: {privileged: true}}}}\n",
    ],
)
def test_init_never_keeps_a_compose_section_the_file_does_not_mean(text: str) -> None:
    with pytest.raises(cfg.ConfigError, match="can't be kept"):
        cfg.compose_section(text)


def test_a_remote_mcp_servers_auth_gives_its_host_a_token_yours_winning(
    root: Path,
) -> None:
    edit_config(root, "auth: {}\n", "auth:\n  bb:\n    token: stored\n")
    edit_config(
        root,
        "  mcp: {}\n",
        "  mcp:\n    claude:\n"
        "      atl: {type: http, url: 'https://mcp.atlassian.com/v1/mcp', auth: bb}\n"
        "      docs: {type: http, url: 'https://docs.example.com/mcp', auth: bb}\n"
        "      plain: {type: http, url: 'https://plain.example.com/mcp'}\n",
    )
    (root / cfg.OVERRIDE_NAME).write_text(
        "auth:\n  mine:\n    token: stored\n"
        "agent:\n  mcp:\n    claude:\n"
        "      docs: {type: http, url: 'https://docs.example.com/v2',"
        " auth: {name: mine, send: bearer}}\n"
    )
    config = cfg.load(root)
    assert config.api("claude") == {
        "mcp.atlassian.com": cfg.ApiAccess("mcp.atlassian.com", "bb"),
        "docs.example.com": cfg.ApiAccess("docs.example.com", "mine", "bearer"),
    }
    assert cfg.mcp_auth_names(config.agent_mcp, config.local_mcp) == {"bb", "mine"}


def test_a_switched_off_servers_auth_gives_no_token(root: Path) -> None:
    # A teammate without the shared server's credential switches it off.
    edit_config(
        root,
        "  mcp: {}\n",
        "  mcp:\n    claude:\n"
        "      atl: {type: http, url: 'https://mcp.atlassian.com/v1/mcp',"
        " auth: jira}\n",
    )
    (root / cfg.OVERRIDE_NAME).write_text(
        "agent:\n  mcp:\n    claude:\n      atl: null\n"
    )
    config = cfg.load(root)
    assert config.api("claude") == {}
    assert config.mcp_auth == {}


def test_mcp_proxied_sends_the_url_through_the_proxy_without_auth() -> None:
    entry = {
        "type": "http",
        "url": "https://mcp.atlassian.com/v1/mcp?x=1",
        "auth": "bb",
        "headers": {"X-Team": "a"},
    }
    assert cfg.mcp_proxied(entry) == {
        "type": "http",
        "url": f"http://127.0.0.1:{cfg.API_PORT}/mcp.atlassian.com/v1/mcp?x=1",
        "headers": {"X-Team": "a"},
    }
    plain = {"type": "http", "url": "https://a.example.com/mcp"}
    assert cfg.mcp_proxied(plain) is plain


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ("url: 'http://mcp.example.com/mcp', auth: bb", "an https URL"),
        ("url: 'https://mcp.example.com:8443/mcp', auth: bb", "an https URL"),
        ("url: 'https://u@mcp.example.com/mcp', auth: bb", "an https URL"),
        ("url: 'https://MCP.example.com/mcp', auth: bb", "an https URL"),
        ("url: 'https://localhost/mcp', auth: bb", "an https URL"),
        ("url: 'https://[x/mcp', auth: bb", "an https URL"),
        ("url: 'https://mcp.example.com/mcp', auth: [bb]", "an `auth` name"),
        (
            "url: 'https://mcp.example.com/mcp', auth: {name: bb, x: 1}",
            "an `auth` name",
        ),
        (
            "url: 'https://mcp.example.com/mcp', auth: {name: bb, send: digest}",
            "send: `basic`",
        ),
        ("url: 'https://mcp.example.com/mcp', auth: nope", "which `auth` doesn't name"),
        ("url: 'https://mcp.example.com/mcp', auth: key", "`key` is an SSH key"),
        (
            "url: 'https://mcp.example.com/mcp', auth: bb, headers: {authorization: x}",
            "sets the Authorization header",
        ),
        (
            "url: 'https://mcp.example.com/mcp', auth: bb, headersHelper: h",
            "sets the Authorization header",
        ),
    ],
)
def test_malformed_mcp_auth_is_refused(root: Path, entry: str, message: str) -> None:
    edit_config(
        root,
        "auth: {}\n",
        "auth:\n  bb:\n    token: stored\n  key:\n    ssh: ~/.ssh/k.pub\n",
    )
    edit_config(
        root, "  mcp: {}\n", f"  mcp: {{claude: {{s: {{type: http, {entry}}}}}}}\n"
    )
    with pytest.raises(cfg.ConfigError, match=re.escape(message)):
        cfg.load(root)


def test_a_command_server_takes_no_auth(root: Path) -> None:
    edit_config(root, "  mcp: {}\n", "  mcp: {claude: {s: {command: x, auth: bb}}}\n")
    with pytest.raises(cfg.ConfigError, match=re.escape("unknown key(s) auth")):
        cfg.load(root)


def test_a_host_gets_one_token(root: Path) -> None:
    edit_config(
        root, "auth: {}\n", "auth:\n  a:\n    token: stored\n  b:\n    token: stored\n"
    )
    edit_config(
        root,
        "  mcp: {}\n",
        "  mcp:\n    claude:\n"
        "      one: {type: http, url: 'https://m.example.com/a', auth: a}\n"
        "      two: {type: http, url: 'https://m.example.com/b', auth: b}\n",
    )
    with pytest.raises(cfg.ConfigError, match="a host gets one token"):
        cfg.load(root)


def test_api_is_no_setting(root: Path) -> None:
    (root / cfg.OVERRIDE_NAME).write_text("api:\n  api.bitbucket.org: bb\n")
    with pytest.raises(cfg.ConfigError, match="unknown setting"):
        cfg.load(root)


def test_an_sse_server_takes_no_auth(root: Path) -> None:
    edit_config(root, "auth: {}\n", "auth:\n  bb:\n    token: stored\n")
    edit_config(
        root,
        "  mcp: {}\n",
        "  mcp: {claude: {s: {type: sse, url: 'https://m.example.com/sse',"
        " auth: bb}}}\n",
    )
    with pytest.raises(cfg.ConfigError, match="only a `type: http` server takes"):
        cfg.load(root)


def test_an_agent_gets_only_its_own_servers_tokens(root: Path) -> None:
    edit_config(root, "auth: {}\n", "auth:\n  bb:\n    token: stored\n")
    edit_config(
        root,
        "  mcp: {}\n",
        "  mcp: {claude: {s: {type: http, url: 'https://m.example.com/mcp',"
        " auth: bb}}}\n",
    )
    config = cfg.load(root)
    assert list(config.api("claude")) == ["m.example.com"]
    assert config.api("codex") == {}


def test_start_over_keeps_the_auth_entries_kept_servers_use(tmp_path: Path) -> None:
    text = (
        "auth:\n  jira:\n    token: stored\n  other:\n    token: stored\n"
        "agent:\n  mcp:\n    claude:\n"
        "      j: {type: http, url: 'https://m.example.com/mcp', auth: jira}\n"
        "      g: {type: http, url: 'https://g.example.com/mcp', auth: global}\n"
    )
    path = tmp_path / cfg.OVERRIDE_NAME
    mcp = cfg.local_mcp(text, path)
    assert cfg.local_mcp_auth(text, path, mcp) == {"jira": {"token": "stored"}}
    bad = text.replace("  jira:\n    token: stored\n", "  jira:\n    ssh: k.pub\n")
    with pytest.raises(cfg.ConfigError, match="must be a token to be kept"):
        cfg.local_mcp_auth(bad, path, cfg.local_mcp(bad, path))
