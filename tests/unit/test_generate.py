# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import access, auth, generate, gitrepos, outbound, proposal
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE
from tests.helpers import commit, edit_config, project, public_key, touch


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = project(tmp_path)
    touch(root, ".env", "SECRET=1")
    touch(root, "secrets/key.json")
    return commit(root)


def compose(
    root: Path, networks: Sequence[str] = (), **settings: Any
) -> tuple[cfg.Config, dict[str, Any]]:
    """The generated compose file for Claude, with settings changed, the
    folder's files committed first: the sandbox's clone holds those."""
    commit(root)
    config = cfg.load(root)
    for key, value in settings.items():
        setattr(config, key, value)
    text, _ = generate.dockerfile(config, CLAUDE, "debian:bookworm-slim")
    path = generate.write_all(
        config,
        CLAUDE,
        dockerfile_text=text,
        networks=list(networks),
        git_identity={"GIT_AUTHOR_NAME": "A $USER"},
    )
    return config, yaml.safe_load(path.read_text())


def bind(source: Path | str, target: Path | str) -> dict[str, Any]:
    return {
        "type": "bind",
        "source": str(source),
        "target": str(target),
        "read_only": True,
    }


def test_the_clone_is_at_the_folders_path_with_its_secrets_hidden(root: Path) -> None:
    config, doc = compose(root)
    service = doc["services"]["claude"]
    assert doc["name"] == f"agbox-{config.folder_id}"
    assert service["working_dir"] == str(root)
    volumes = service["volumes"]
    assert volumes[0] == {"type": "volume", "source": "workspace", "target": str(root)}
    assert doc["volumes"]["workspace"] == {
        "name": f"agbox-{config.folder_id}_workspace",
        "external": True,
    }
    assert bind(config.state_dir / "empty", root / ".env") in volumes
    assert {
        "type": "tmpfs",
        "target": str(root / "secrets"),
        "tmpfs": {"mode": 0o1777},
    } in volumes
    assert {
        "type": "volume",
        "source": "claude-home",
        "target": "/home/agent/.claude",
    } in volumes
    assert "networks" not in service


def test_replace_wins_over_hidden(root: Path) -> None:
    touch(root, ".env.agbox", "APP_ENV=local")
    _, doc = compose(root, replace={".env": ".env.agbox"})
    mounts = [
        v
        for v in doc["services"]["claude"]["volumes"]
        if v["target"] == str(root / ".env")
    ]
    assert mounts == [bind(root / ".env.agbox", root / ".env")]


def test_replace_refuses_missing_source_and_outside_target(root: Path) -> None:
    with pytest.raises(cfg.ConfigError):
        compose(root, replace={".env": "nope"})
    touch(root, "ok")
    with pytest.raises(cfg.ConfigError):
        compose(root, replace={"../elsewhere": "ok"})


def test_blocks_host_by_default_and_never_gains_privileges(root: Path) -> None:
    _, doc = compose(root)
    service = doc["services"]["claude"]
    assert service["user"] == "0:0"
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert service["pids_limit"] == generate.PIDS_LIMIT == 4096
    assert service["cap_drop"] == ["ALL"]
    assert "NET_ADMIN" in service["cap_add"]
    assert service["environment"]["AGBOX_HOST_PORTS"] == ""
    assert "extra_hosts" not in service
    # Scripts tell the sandbox from the host by it (documentation/AGBOX.md).
    assert service["environment"]["AGBOX"] == "1"


def test_agboxs_skills_are_mounted_read_only_and_copied_for_the_agent(
    root: Path,
) -> None:
    config, doc = compose(root)
    service = doc["services"]["claude"]
    assert service["environment"]["AGBOX_SKILLS_DIR"] == "/home/agent/.claude/skills"
    mount = next(v for v in service["volumes"] if v["target"] == generate.SKILLS_TARGET)
    assert mount["read_only"] is True
    skill = Path(mount["source"]) / "agbox-self-analysis" / "SKILL.md"
    assert skill.read_text().startswith("---\nname: agbox-self-analysis\n")
    assert config.state_dir in skill.parents  # outside the folder
    assert "$ARGUMENTS" in skill.read_text()  # why it runs reaches the agent
    entrypoint = generate.ENTRYPOINT_SH
    assert '"$AGBOX_SKILLS_DIR/$name"' in entrypoint
    assert "@SKILLS_TARGET@" not in entrypoint


def test_the_skills_that_propose_say_where_and_how(root: Path) -> None:
    target = f"{proposal.MOUNT_TARGET}/{proposal.FILE_NAME}"
    for name in ("agbox-self-analysis", "agbox-setup"):
        text = generate.SKILLS[name]
        assert "@" + "PROPOSAL" not in text
        assert target in text and "why:" in text and "/exit" in text


def test_only_the_user_starts_agbox_setup() -> None:
    front = generate.SKILLS["agbox-setup"].split("---")[1]
    assert yaml.safe_load(front)["disable-model-invocation"] is True
    front = generate.SKILLS["agbox-self-analysis"].split("---")[1]
    assert "disable-model-invocation" not in yaml.safe_load(front)


def test_the_security_check_is_shipped_for_the_user_alone(root: Path) -> None:
    config, _ = compose(root)
    written = config.state_dir / "skills" / "agbox-security-check" / "SKILL.md"
    text = written.read_text()
    assert text == generate.SKILLS["agbox-security-check"]
    front = yaml.safe_load(text.split("---")[1])
    assert front["name"] == "agbox-security-check"
    # Probing for ways out is the user's call, never the model's own.
    assert front["disable-model-invocation"] is True
    assert "$ARGUMENTS" in text
    # It only looks: no proposal, and no secret's value in what it prints.
    assert proposal.FILE_NAME not in text
    assert "Never print a secret's value" in text


def test_the_proposal_folder_is_the_one_writable_mount_of_agboxs_state(
    root: Path,
) -> None:
    config, doc = compose(root)
    volumes = doc["services"]["claude"]["volumes"]
    mount = next(v for v in volumes if v["target"] == proposal.MOUNT_TARGET)
    assert "read_only" not in mount
    assert Path(mount["source"]) == proposal.folder(config)
    assert proposal.folder(config).is_dir()
    writable = [
        v
        for v in volumes
        if v["type"] == "bind"
        and not v.get("read_only")
        and config.state_dir in Path(v["source"]).parents
    ]
    assert writable == [mount]
    # Left out of the image's build context.
    ignored = (config.state_dir / ".dockerignore").read_text().split()
    assert proposal.FOLDER_NAME in ignored


@pytest.mark.parametrize("outbound", ["strict", "open"])
def test_host_ports_open_those_ports_alone_through_the_firewall(
    root: Path, outbound: str
) -> None:
    _, doc = compose(root, host_ports=[5432, 6379], outbound=outbound)
    service = doc["services"]["claude"]
    environment = service["environment"]
    assert environment["AGBOX_HOST_PORTS"] == "5432 6379"
    assert "NET_ADMIN" in service["cap_add"]  # the firewall is always set up
    assert service["extra_hosts"] == ["host.docker.internal:host-gateway"]
    if outbound == "strict":  # reached directly: the proxy refuses this machine
        assert "host.docker.internal" in environment["NO_PROXY"].split(",")


@pytest.mark.parametrize(
    ("settings", "expected"),
    [
        (
            {},
            {"SETUID", "SETGID", "SETPCAP", "NET_ADMIN", "NET_RAW", "CHOWN"}
            | {"DAC_OVERRIDE"},
        ),
        (
            {"outbound": "open"},
            {"SETUID", "SETGID", "SETPCAP", "NET_ADMIN", "NET_RAW", "CHOWN"}
            | {"DAC_OVERRIDE"},
        ),
        (
            {"outbound": "open", "host_ports": [5432]},
            {"SETUID", "SETGID", "SETPCAP", "NET_ADMIN", "NET_RAW", "CHOWN"}
            | {"DAC_OVERRIDE"},
        ),
    ],
)
def test_root_gets_only_the_capabilities_its_setup_needs(
    root: Path, settings: dict[str, Any], expected: set[str]
) -> None:
    config = cfg.load(root)
    for key, value in settings.items():
        setattr(config, key, value)
    assert set(generate.capabilities(config)) == expected
    # Never the ones Docker gives by default for nothing agbox does.
    assert not {"MKNOD", "SYS_CHROOT", "KILL", "FSETID"} & expected


def test_memory_is_limited_to_a_share_of_dockers(root: Path) -> None:
    config = cfg.load(root)
    path = generate.write_all(
        config, CLAUDE, None, networks=[], git_identity={}, memory=8 * 2**30
    )
    assert yaml.safe_load(path.read_text())["services"]["claude"]["mem_limit"] == (
        "6144m"
    )
    path = generate.write_all(config, CLAUDE, None, networks=[], git_identity={})
    assert "mem_limit" not in yaml.safe_load(path.read_text())["services"]["claude"]


def test_the_terminal_is_named_to_the_agent(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setenv("TERM_PROGRAM", "iTerm.app")
    monkeypatch.delenv("COLORTERM", raising=False)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    _, doc = compose(root)
    environment = doc["services"]["claude"]["environment"]
    assert environment["TERM"] == "xterm-256color"
    assert environment["TERM_PROGRAM"] == "iTerm.app"
    assert "COLORTERM" not in environment
    assert "AWS_SECRET_ACCESS_KEY" not in environment


def test_the_entrypoint_refuses_to_start_without_its_root_setup() -> None:
    entrypoint = generate.ENTRYPOINT_SH
    assert "AGBOX_SET_UP=1 exec setpriv --reuid=agent" in entrypoint
    assert 'if [ "${AGBOX_SET_UP:-}" != 1 ]; then' in entrypoint


def test_strict_outbound_goes_through_the_proxy_with_the_list_read_only(
    root: Path,
) -> None:
    config, doc = compose(root, services=["mysql"])
    service = doc["services"]["claude"]
    environment = service["environment"]
    assert environment["AGBOX_OUTBOUND"] == "strict"
    assert environment["HTTPS_PROXY"] == "http://127.0.0.1:3128"
    assert "mysql" in environment["NO_PROXY"].split(",")
    assert (
        bind(outbound.published_dir(config), "/run/agbox/outbound")
        in (service["volumes"])
    )
    assert "NET_ADMIN" in service["cap_add"]


def test_open_outbound_has_no_proxy(root: Path) -> None:
    _, doc = compose(root, outbound="open")
    environment = doc["services"]["claude"]["environment"]
    assert environment["AGBOX_OUTBOUND"] == "open"
    assert "HTTPS_PROXY" not in environment


def test_nothing_of_the_folder_is_mounted_but_its_rules(root: Path) -> None:
    touch(root, "AGBOX-RULES.md", "rules")
    config, doc = compose(root)
    sources = {
        v["source"] for v in doc["services"]["claude"]["volumes"] if "source" in v
    }
    rules = root / "AGBOX-RULES.md"
    assert {s for s in sources if s.startswith(str(root))} == {str(rules)}
    assert bind(rules, rules) in doc["services"]["claude"]["volumes"]


def test_dollar_signs_stay_literal(root: Path) -> None:
    _, doc = compose(root)
    assert doc["services"]["claude"]["environment"]["GIT_AUTHOR_NAME"] == "A $$USER"


def test_networks(root: Path) -> None:
    _, doc = compose(root, networks=["app_sail", "agbox-x-services"])
    service = doc["services"]["claude"]
    assert service["networks"] == ["net0", "net1"]
    assert doc["networks"]["net0"] == {"external": True, "name": "app_sail"}
    assert doc["networks"]["net1"] == {"external": True, "name": "agbox-x-services"}


def test_recipe_hash_follows_everything_the_image_depends_on(root: Path) -> None:
    config = cfg.load(root)
    values = {"NODE_VERSION": "1.0"}
    text, digest = generate.dockerfile(config, CLAUDE, "app:1", "sha256:a", values)
    assert 'ARG NODE_VERSION="1.0"' in text
    assert 'LABEL agbox.value.NODE_VERSION="1.0"' in text
    assert 'LABEL agbox.base-id="sha256:a"' in text
    assert text.rstrip().endswith(f'LABEL agbox.recipe="{digest}"')
    assert generate.dockerfile(config, CLAUDE, "app:1", "sha256:a", values)[1] == (
        digest
    )
    for variant in (
        ("app:2", "sha256:a", {"NODE_VERSION": "1.0"}),
        ("app:1", "sha256:b", {"NODE_VERSION": "1.0"}),
        ("app:1", "sha256:a", {"NODE_VERSION": "1.1"}),
    ):
        assert generate.dockerfile(config, CLAUDE, *variant)[1] != digest, variant
    config.install = ["echo extra"]
    assert generate.dockerfile(config, CLAUDE, "app:1", "sha256:a", values)[1] != (
        digest
    )


def test_claude_settings_are_enforced_with_prompts_on_by_default(root: Path) -> None:
    config, doc = compose(root)
    folder = config.state_dir / "managed" / "claude"
    assert bind(folder, "/etc/claude-code") in doc["services"]["claude"]["volumes"]
    written = json.loads((folder / "managed-settings.json").read_text())
    assert written == {"sandbox": {"enabled": False}}

    config, doc = compose(
        root,
        agent_settings={
            "claude": {
                "permissions": {"defaultMode": "bypassPermissions"},
                "sandbox": {"autoAllowBashIfSandboxed": True},
            }
        },
    )
    written = json.loads((folder / "managed-settings.json").read_text())
    assert written == {
        "permissions": {"defaultMode": "bypassPermissions"},
        "sandbox": {"enabled": False, "autoAllowBashIfSandboxed": True},
    }


def test_agent_mcp_becomes_claudes_only_servers_and_goes_when_removed(
    root: Path,
) -> None:
    folder = cfg.load(root).state_dir / "managed" / "claude"
    compose(root)
    assert not (folder / "managed-mcp.json").exists()  # .mcp.json stays in charge

    docs = {"type": "http", "url": "https://docs.example.com/mcp"}
    config, doc = compose(
        root,
        agent_mcp={"claude": {"docs": docs}},
        local_mcp={"claude": {"docs": None, "mine": {"command": "my-mcp"}}},
    )
    assert bind(folder, "/etc/claude-code") in doc["services"]["claude"]["volumes"]
    written = json.loads((folder / "managed-mcp.json").read_text())
    assert written == {"mcpServers": {"mine": {"command": "my-mcp"}}}

    compose(root, agent_mcp={"claude": {}})  # listed, no servers: none at all
    assert json.loads((folder / "managed-mcp.json").read_text()) == {"mcpServers": {}}

    (folder / ".managed-mcp.json.tmp").write_text("")  # another run writing
    compose(root)
    assert not (folder / "managed-mcp.json").exists()
    assert (folder / "managed-settings.json").exists()
    assert (folder / ".managed-mcp.json.tmp").exists()


def test_changing_agent_settings_keeps_the_image(root: Path) -> None:
    config = cfg.load(root)
    text, digest = generate.dockerfile(config, CLAUDE, "x")
    assert "managed-settings" not in text
    config.agent_settings = {"claude": {"permissions": {"deny": ["Bash(rm:*)"]}}}
    assert generate.dockerfile(config, CLAUDE, "x")[1] == digest


def test_proxy_is_in_the_image_and_the_recipe(root: Path) -> None:
    config = cfg.load(root)
    text, digest = generate.dockerfile(config, CLAUDE, "x")
    assert "COPY proxy.py /usr/local/bin/agbox-proxy" in text
    with mock.patch.object(generate, "PROXY_PY", generate.PROXY_PY + "#"):
        assert generate.dockerfile(config, CLAUDE, "x")[1] != digest


def test_dockerfile_installs_agent_then_config_steps(root: Path) -> None:
    config = cfg.load(root)
    config.install = ["pipx install ww", "echo one\necho two"]
    text, _ = generate.dockerfile(config, CLAUDE, "sail-8.4/app")
    assert text.splitlines()[1] == "FROM sail-8.4/app"
    assert text.index("claude.ai/install.sh") < text.index("RUN pipx install ww")
    assert text.index("RUN pipx install ww") < text.index("setcap -r")
    assert "RUN <<'AGBOX_STEP'\nset -e\necho one\necho two\nAGBOX_STEP" in text
    assert 'ENV CLAUDE_CONFIG_DIR="/home/agent/.claude"' in text
    assert f'LABEL agbox.image-format="{generate.IMAGE_FORMAT}"' in text
    assert 'CMD ["claude"]\nLABEL agbox.recipe=' in text


def test_shell_scripts_have_every_placeholder_filled() -> None:
    for script in (generate.SETUP_SH, generate.ENTRYPOINT_SH):
        assert re.search(r"@[A-Z_]+@", script) is None
    assert generate.SSH_KEYS_TARGET in generate.ENTRYPOINT_SH


@pytest.mark.parametrize("name", ["SETUP_SH", "ENTRYPOINT_SH"])
def test_shell_scripts_parse(tmp_path: Path, name: str) -> None:
    script = tmp_path / "script.sh"
    script.write_text(getattr(generate, name), encoding="utf-8")
    result = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_without_git_the_identity_is_gits_default(tmp_path: Path) -> None:
    with mock.patch.object(generate.subprocess, "run", side_effect=FileNotFoundError):
        assert generate.host_git_identity(tmp_path) == {}


def test_the_entrypoint_keeps_the_agent_as_a_child_that_sigio_cannot_reach() -> None:
    script = generate.ENTRYPOINT_SH
    tail = script[script.rindex("trap '' IO INT") :]
    assert 'exec "$@"' not in tail
    # The terminal stays the agent's stdin: a background job's would be /dev/null.
    assert "exec 3<&0" in tail
    assert '"$@" <&3 3<&- &' in tail
    assert 'trap \'kill -TERM "$child"' in tail
    # The working directory is the folder: nothing in it is imported.
    assert "python3 -I -c '" in tail


def test_generated_files_live_outside_the_folder(root: Path) -> None:
    config, _ = compose(root)
    assert root not in config.state_dir.parents
    assert not (root / ".agbox").exists()
    assert (config.state_dir / "compose.claude.yaml").is_file()


@pytest.mark.parametrize("name", ["empty", "compose.claude.yaml", "entrypoint.sh"])
def test_a_link_among_the_generated_files_is_refused(
    root: Path, tmp_path: Path, name: str
) -> None:
    config, _ = compose(root)
    victim = touch(tmp_path, "victim", "keep me")
    target = config.state_dir / name
    target.unlink()
    target.symlink_to(victim)
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        compose(root)
    assert victim.read_text() == "keep me"


def test_generated_files_are_replaced_whole_and_readable(root: Path) -> None:
    config, _ = compose(root)
    path = config.state_dir / "entrypoint.sh"
    path.write_text("stale")
    compose(root)
    assert path.read_text() == generate.ENTRYPOINT_SH
    assert path.stat().st_mode & 0o777 == 0o644
    # No temporary file (.<name>.<random>) is left beside the generated ones;
    # .dockerignore is itself a generated file.
    leftovers = [
        p
        for p in config.state_dir.iterdir()
        if p.name.startswith(".") and p.name != ".dockerignore"
    ]
    assert not leftovers


def test_a_linked_replace_source_in_the_folder_is_refused(
    root: Path, tmp_path: Path
) -> None:
    key = touch(tmp_path, "id_ed25519", "PRIVATE")
    (root / ".env.agbox").symlink_to(key)
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        compose(root, replace={".env": ".env.agbox"})
    (root / ".env.agbox").unlink()
    (root / "local").symlink_to(tmp_path)
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        compose(root, replace={".env": "local/id_ed25519"})


def test_a_replace_source_outside_the_folder_may_be_a_link(
    root: Path, tmp_path: Path
) -> None:
    real = touch(tmp_path, "real.env", "A=1")
    (tmp_path / "link.env").symlink_to(real)
    _, data = compose(root, replace={".env": str(tmp_path / "link.env")})
    assert bind(real, root / ".env") in data["services"]["claude"]["volumes"]


def test_a_replace_source_in_the_folder_spelled_another_way_must_not_be_a_link(
    root: Path, tmp_path: Path
) -> None:
    (root / ".env.agbox").symlink_to(touch(tmp_path, "id_ed25519"))
    (tmp_path / "alias").symlink_to(root)  # e.g. /tmp for /private/tmp
    source = str(tmp_path / "alias" / ".env.agbox")
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        compose(root, replace={".env": source})
    (root / ".env.agbox").unlink()
    touch(root, ".env.agbox")
    _, data = compose(root, replace={".env": source})
    volumes = data["services"]["claude"]["volumes"]
    assert bind(root.resolve() / ".env.agbox", root / ".env") in volumes


def test_a_private_key_file_is_warned_about(root: Path, tmp_path: Path) -> None:
    config = cfg.load(root)
    private = auth.SshKey("deploy", None, None, private_file=tmp_path / "k")
    public = auth.SshKey("other", public_key(b"o"), "SHA256:o")
    found = generate.warnings(config, access.Setup(ssh_keys=[private, public]))
    assert len(found) == 1
    assert "auth: `deploy` is a private key file" in found[0]
    git = access.Setup(warnings=["remote x: something"])
    assert generate.warnings(config, git) == ["remote x: something"]


def test_the_build_context_is_the_state_folder(root: Path) -> None:
    config, data = compose(root)
    assert data["services"]["claude"]["build"]["context"] == str(config.state_dir)


def test_the_gateways_of_joined_networks_reach_the_sandbox(root: Path) -> None:
    config = cfg.load(root)
    text, _ = generate.dockerfile(config, CLAUDE, "debian:bookworm-slim")
    path = generate.write_all(
        config,
        CLAUDE,
        dockerfile_text=text,
        networks=["a", "b"],
        git_identity={},
        gateways=["172.30.0.1", "192.168.96.1"],
    )
    environment = yaml.safe_load(path.read_text())["services"]["claude"]["environment"]
    assert environment["AGBOX_GATEWAYS"] == "172.30.0.1 192.168.96.1"


def test_the_agent_holds_a_placeholder_of_the_stored_token_s_kind(
    root: Path,
) -> None:
    config = cfg.load(root)
    path = generate.write_all(
        config, CLAUDE, None, networks=[], git_identity={}, token="sk-ant-oat01-real"
    )
    text = path.read_text()
    assert "sk-ant-oat01-real" not in text
    service = yaml.safe_load(text)["services"]["claude"]
    environment = service["environment"]
    assert CLAUDE.credential is not None
    token = CLAUDE.credential.kinds[0]
    assert environment["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:3129"
    assert environment["CLAUDE_CODE_OAUTH_TOKEN"] == token.placeholder
    assert "ANTHROPIC_API_KEY" not in environment
    assert environment["AGBOX_CREDENTIAL_HEADER"] == "bearer"
    assert environment["AGBOX_CREDENTIAL_HOST"] == "api.anthropic.com"
    assert environment["AGBOX_STORED_LOGIN"] == "/home/agent/.claude/.credentials.json"
    source = generate.credential_file(config, CLAUDE)
    assert bind(source, generate.CREDENTIAL_TARGET) in service["volumes"]
    assert source.read_text() == "sk-ant-oat01-real\n"
    assert config.state_dir in source.parents  # outside the folder
    assert oct(source.stat().st_mode & 0o777) == oct(0o600)
    assert {"CHOWN", "DAC_OVERRIDE"} <= set(service["cap_add"])


def test_an_api_key_gets_its_own_variable_and_header(root: Path) -> None:
    config = cfg.load(root)
    path = generate.write_all(
        config, CLAUDE, None, networks=[], git_identity={}, token="sk-ant-api03-real"
    )
    text = path.read_text()
    assert "sk-ant-api03-real" not in text
    environment = yaml.safe_load(text)["services"]["claude"]["environment"]
    assert CLAUDE.credential is not None
    assert environment["ANTHROPIC_API_KEY"] == CLAUDE.credential.kinds[1].placeholder
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in environment
    assert environment["AGBOX_CREDENTIAL_HEADER"] == "x-api-key"


def test_a_token_of_no_known_kind_is_never_written(root: Path) -> None:
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError, match="subscription token"):
        generate.write_all(
            config, CLAUDE, None, networks=[], git_identity={}, token="other-token"
        )
    assert not generate.credential_file(config, CLAUDE).exists()


def test_without_a_token_the_proxy_has_no_kind_to_start_with(root: Path) -> None:
    # The build's compose file: a sandbox started from it stops at once.
    _, doc = compose(root)
    environment = doc["services"]["claude"]["environment"]
    assert environment["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:3129"
    assert environment["AGBOX_CREDENTIAL_HOST"] == "api.anthropic.com"
    assert "AGBOX_CREDENTIAL_HEADER" not in environment
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in environment
    assert "ANTHROPIC_API_KEY" not in environment


def test_the_entrypoint_hands_the_token_to_the_proxy_only() -> None:
    entrypoint = generate.ENTRYPOINT_SH
    assert "@CREDENTIAL_TARGET@" not in entrypoint
    assert 'chmod 700 "$folder"' in entrypoint
    assert "cp /run/agbox-credential/token /run/agbox-proxy/credential" in entrypoint
    assert "chown -R agbox-proxy:agbox-proxy /run/agbox-proxy" in entrypoint
    # No token, no start.
    assert "the agent's token did not reach the sandbox; not starting" in entrypoint


def test_home_volume_names_follow_the_compose_project(root: Path) -> None:
    config = cfg.load(root)
    assert generate.home_volume_names(config, CLAUDE) == [
        f"{generate.project_name(config)}_claude-home"
    ]


APP = access.TokenRoute("bitbucket.org", "team/app", False, "x-token-auth:test-token")
GROUP = access.TokenRoute("example.com", "group", True, "x-token-auth:group-token")
ENDPOINT = APP.endpoint("team/app.git")
GIT = access.Setup(
    tokens=[APP, GROUP],
    rewrites=[
        (ENDPOINT, "git@bitbucket.org:team/app.git"),
        ("ssh://git@git.example.com/team/x.git", "git@work-git:team/x.git"),
    ],
    known_hosts=["git.example.com ssh-ed25519 AAAA"],
    excluded=[gitrepos.Repo("example.com", "group/keyed")],
)


def _git_compose(root: Path, git: access.Setup) -> tuple[cfg.Config, dict[str, Any]]:
    config = cfg.load(root)
    path = generate.write_all(
        config, CLAUDE, dockerfile_text=None, networks=[], git_identity={}, git=git
    )
    return config, yaml.safe_load(path.read_text())


def test_remotes_with_a_token_go_through_the_proxys_git_port(root: Path) -> None:
    config, data = _git_compose(root, GIT)
    service = data["services"]["claude"]
    environment = service["environment"]
    assert (
        environment["AGBOX_GIT_REPOS"] == "bitbucket.org/team/app example.com/group/*"
    )
    assert environment["AGBOX_GIT_EXCLUDED"] == "example.com/group/keyed"
    assert environment["AGBOX_GIT_REWRITES"].splitlines() == [
        f"{ENDPOINT} git@bitbucket.org:team/app.git",
        "ssh://git@git.example.com/team/x.git git@work-git:team/x.git",
    ]
    assert environment["AGBOX_SSH_KNOWN_HOSTS"] == "git.example.com ssh-ed25519 AAAA"
    assert {
        "type": "bind",
        "source": str(generate.git_token_folder(config)),
        "target": generate.GIT_TOKENS_TARGET,
        "read_only": True,
    } in service["volumes"]
    # Copying the tokens for the proxy's user takes these, as for strict outbound.
    assert {"CHOWN", "DAC_OVERRIDE"} <= set(service["cap_add"])


def test_without_a_token_no_git_port_and_no_token_mount(root: Path) -> None:
    git = access.Setup(rewrites=GIT.rewrites[1:])
    config, data = _git_compose(root, git)
    service = data["services"]["claude"]
    assert "AGBOX_GIT_REPOS" not in service["environment"]
    assert "AGBOX_GIT_REWRITES" in service["environment"]
    sources = [v.get("source") for v in service["volumes"] if isinstance(v, dict)]
    assert str(generate.git_token_folder(config)) not in sources


def test_git_tokens_are_written_privately_for_the_mount(root: Path) -> None:
    config, _ = _git_compose(root, GIT)
    folder = generate.git_token_folder(config)
    assert (folder / "1").read_text() == "x-token-auth:test-token\n"
    assert (folder / "2").read_text() == "x-token-auth:group-token\n"
    assert (folder / "1").stat().st_mode & 0o777 == 0o600


def test_the_entrypoint_knows_where_the_git_tokens_are() -> None:
    text = generate.ENTRYPOINT_SH
    assert "@GIT_TOKENS_TARGET@" not in text
    assert generate.GIT_TOKENS_TARGET in text


def test_ssh_keys_hosts_and_the_agent_reach_the_sandbox(
    root: Path, tmp_path: Path
) -> None:
    private = touch(tmp_path, "keys/work", "-----BEGIN OPENSSH PRIVATE KEY-----\n")
    git = access.Setup(
        keys=["deploy", "work"],
        hosts=[
            access.SshHost("agbox-1", "github.com", "git", 22, 1),
            access.SshHost("agbox-2", "git.example.com", "git", 2222, 2),
        ],
        every_host=[1],
        ssh_keys=[
            auth.SshKey("deploy", public_key(b"d"), "SHA256:d"),
            auth.SshKey("work", None, None, private_file=private),
        ],
        agent_socket=tmp_path / "agent.sock",
    )
    _, data = _git_compose(root, git)
    service = data["services"]["claude"]
    environment = service["environment"]
    assert environment["AGBOX_SSH_KEYS"].splitlines() == [
        f"1 public {public_key(b'd')}",
        "2 file",
    ]
    assert environment["AGBOX_SSH_HOSTS"].splitlines() == [
        "agbox-1 github.com git 22 1",
        "agbox-2 git.example.com git 2222 2",
    ]
    assert environment["AGBOX_SSH_EVERY_HOST"] == "1"
    assert bind(private, f"{generate.SSH_KEYS_TARGET}/2") in service["volumes"]
    sources = [v.get("source") for v in service["volumes"] if isinstance(v, dict)]
    assert str(tmp_path / "agent.sock") in sources


def test_the_entrypoint_writes_a_host_per_remote() -> None:
    text = generate.ENTRYPOINT_SH
    assert "AGBOX_SSH_HOSTS" in text
    assert "IdentitiesOnly yes" in text
    assert "Host * !agbox-*" in text  # "*"'s key: not for a remote's own host
    assert 'rm -f "$HOME"/.ssh/agbox_key_*' in text  # an earlier start's keys


def _api_config(root: Path) -> cfg.Config:
    edit_config(root, "auth: {}\n", "auth:\n  bb:\n    token: stored\n")
    edit_config(
        root,
        "  mcp: {}\n",
        "  mcp:\n    claude:\n"
        "      atl: {type: http, url: 'https://mcp.atlassian.com/v1/mcp', auth: bb}\n"
        "      docs: {type: http, url: 'https://docs.example.com/mcp',"
        " auth: {name: bb, send: bearer}}\n",
    )
    return cfg.load(root)


def test_mcp_servers_with_auth_go_through_the_proxys_api_port(root: Path) -> None:
    config = _api_config(root)
    path = generate.write_all(
        config,
        CLAUDE,
        dockerfile_text=None,
        networks=[],
        git_identity={},
        api_tokens=["user:tok-1-test", "x:tok-2-test"],
    )
    service = yaml.safe_load(path.read_text())["services"]["claude"]
    assert service["environment"]["AGBOX_API_HOSTS"] == (
        "mcp.atlassian.com:basic:GET,POST,DELETE "
        "docs.example.com:bearer:GET,POST,DELETE"
    )
    assert {
        "type": "bind",
        "source": str(generate.api_token_folder(config)),
        "target": generate.API_TOKENS_TARGET,
        "read_only": True,
    } in service["volumes"]
    assert {"CHOWN", "DAC_OVERRIDE"} <= set(service["cap_add"])
    folder = generate.api_token_folder(config)
    assert (folder / "1").read_text() == "user:tok-1-test\n"
    assert (folder / "2").read_text() == "x:tok-2-test\n"
    assert (folder / "1").stat().st_mode & 0o777 == 0o600
    managed = config.state_dir / "managed" / "claude" / "managed-mcp.json"
    assert json.loads(managed.read_text())["mcpServers"]["atl"] == {
        "type": "http",
        "url": f"http://127.0.0.1:{cfg.API_PORT}/mcp.atlassian.com/v1/mcp",
    }
    # Neither the compose file nor anything the agent reads holds a token.
    assert "tok-" not in path.read_text()
    assert "tok-" not in managed.read_text()


def test_without_api_no_api_port_and_no_token_mount(root: Path) -> None:
    config = cfg.load(root)
    path = generate.write_all(
        config, CLAUDE, dockerfile_text=None, networks=[], git_identity={}
    )
    service = yaml.safe_load(path.read_text())["services"]["claude"]
    assert "AGBOX_API_HOSTS" not in service["environment"]
    sources = [v.get("source") for v in service["volumes"] if isinstance(v, dict)]
    assert str(generate.api_token_folder(config)) not in sources


def test_the_entrypoint_knows_where_the_api_tokens_are() -> None:
    text = generate.ENTRYPOINT_SH
    assert "@API_TOKENS_TARGET@" not in text
    assert generate.API_TOKENS_TARGET in text
