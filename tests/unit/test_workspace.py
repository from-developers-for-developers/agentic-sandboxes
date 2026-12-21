# SPDX-License-Identifier: GPL-3.0-or-later
"""An isolated workspace: its settings, the compose file it makes and the
helper container's limits."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from agentic_sandboxes import config as cfg
from agentic_sandboxes import docker, generate, rules, workspace
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import workspace as workspace_cli
from agentic_sandboxes.errors import AgboxError
from tests.helpers import edit_config, project, touch


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = project(tmp_path)
    touch(root, ".env", "SECRET=1")
    touch(root, "secrets/key.json")
    return root


def isolate(root: Path, copy: str = "[]") -> None:
    edit_config(
        root,
        "  workspace: shared\n",
        "  workspace: isolated\n",
    )
    edit_config(root, "  copy: []\n", f"  copy: {copy}\n")


def compose(root: Path) -> tuple[cfg.Config, dict[str, Any]]:
    config = cfg.load(root)
    text, _ = generate.dockerfile(config, CLAUDE, "debian:bookworm-slim")
    path = generate.write_all(
        config, CLAUDE, dockerfile_text=text, networks=[], git_identity={}
    )
    return config, yaml.safe_load(path.read_text())


def test_a_new_folder_shares_itself_and_says_how_to_isolate(root: Path) -> None:
    text = (root / cfg.CONFIG_NAME).read_text()
    assert "  workspace: shared\n" in text
    assert "isolated: a clone of this repository" in text
    config = cfg.load(root)
    assert config.workspace == "shared"
    assert config.copy == []


def test_isolated_and_copy_are_read_and_kept_by_a_rerun(root: Path) -> None:
    isolate(root, copy='[conf/local.yml, "testdata/", conf/local.yml]')
    config = cfg.load(root)
    assert config.workspace == "isolated"
    assert config.copy == ["conf/local.yml", "testdata"]
    text = cfg.render(["claude"], workspace=config.workspace, copy=config.copy)
    assert cfg.load(root, text=text).copy == ["conf/local.yml", "testdata"]


@pytest.mark.parametrize(
    "value", ["sometimes", "[isolated]", "true"], ids=["word", "list", "bool"]
)
def test_an_unknown_workspace_is_refused(root: Path, value: str) -> None:
    edit_config(root, "  workspace: shared\n", f"  workspace: {value}\n")
    with pytest.raises(cfg.ConfigError, match="sandbox.workspace"):
        cfg.load(root)


@pytest.mark.parametrize(
    "entry", ["/etc/passwd", "../other", "a/../../b", ".git", ".git/config", "."]
)
def test_copy_stays_inside_the_folder_and_out_of_git(root: Path, entry: str) -> None:
    edit_config(root, "  copy: []\n", f'  copy: ["{entry}"]\n')
    with pytest.raises(cfg.ConfigError, match="sandbox.copy"):
        cfg.load(root)


def test_isolated_mounts_the_clone_not_the_folder(root: Path) -> None:
    isolate(root)
    config, doc = compose(root)
    service = doc["services"]["claude"]
    volumes = service["volumes"]
    assert volumes[0] == {"type": "volume", "source": "workspace", "target": str(root)}
    assert not any(
        v.get("type") == "bind" and v.get("source") == str(root) for v in volumes
    )
    assert doc["volumes"]["workspace"] == {
        "name": workspace.volume_name(config),
        "external": True,
    }
    assert service["environment"]["AGBOX_WORKSPACE"] == "isolated"
    # The clone's own git and settings: none of this machine's mounted over it.
    targets = [v["target"] for v in volumes]
    assert not any("/.git/" in t or t.endswith("/.git") for t in targets)
    assert str(root / cfg.CONFIG_NAME) not in targets
    # Hidden paths still read as empty there.
    assert str(root / ".env") in targets
    assert str(root / "secrets") in targets


def test_shared_still_mounts_the_folder_and_protects_its_git(root: Path) -> None:
    (root / ".git" / "hooks").mkdir(parents=True)
    (root / ".git" / "config").write_text("")
    (root / ".git" / "HEAD").write_text("ref: refs/heads/dev\n")
    config, doc = compose(root)
    volumes = doc["services"]["claude"]["volumes"]
    assert volumes[0] == {"type": "bind", "source": str(root), "target": str(root)}
    assert "workspace" not in doc["volumes"]
    assert doc["services"]["claude"]["environment"]["AGBOX_WORKSPACE"] == "shared"
    assert any(v["target"] == str(root / ".git" / "config") for v in volumes)


def test_isolated_ww_gets_its_own_side_state_and_read_only_cards(root: Path) -> None:
    isolate(root)
    touch(root, "ww.json", "{}")
    config, doc = compose(root)
    service = doc["services"]["claude"]
    assert service["environment"]["WW_SIDE"] == workspace.ww_side(config)
    assert service["environment"]["AGBOX_WW_CARDS"] == workspace.WW_CARDS_TARGET
    assert {
        "type": "bind",
        "source": str(workspace.ww_store(config)),
        "target": str(root / ".ww"),
    } in service["volumes"]
    assert {
        "type": "bind",
        "source": str(workspace.ww_cards(config)),
        "target": workspace.WW_CARDS_TARGET,
        "read_only": True,
    } in service["volumes"]
    # Outside the folder and the generated files `agbox reset` removes.
    assert root not in workspace.ww_store(config).parents
    assert config.state_dir not in workspace.ww_store(config).parents


def test_without_ww_nothing_of_it_is_mounted(root: Path) -> None:
    isolate(root)
    _, doc = compose(root)
    service = doc["services"]["claude"]
    assert "WW_SIDE" not in service["environment"]
    assert not any(v["target"].endswith("/.ww") for v in service["volumes"])


def test_the_ww_side_is_a_valid_id_of_ww(tmp_path: Path) -> None:
    long = tmp_path / ("a-very-long-project-name-" * 4)
    long.mkdir()
    config = cfg.Config(root=long, agents=["claude"], default_agent="claude")
    side = workspace.ww_side(config)
    assert side.startswith("agbox:")
    assert len(side) <= 64
    assert side.endswith(config.folder_id.rpartition("-")[2])
    assert "/" not in side


def test_the_transfers_stay_out_of_the_image_build(root: Path) -> None:
    config, _ = compose(root)
    ignored = (config.state_dir / ".dockerignore").read_text().split()
    assert "workspace" in ignored
    assert (config.state_dir / "workspace.sh").read_text() == generate.WORKSPACE_SH


def test_the_helper_has_no_network_and_only_what_handing_over_takes() -> None:
    args = docker.helper_command(
        "agbox/x-claude:latest",
        "agbox-x_workspace",
        "/Users/me/x",
        [("/state/in", "/run/agbox-workspace/in", True), ("/state/out", "/o", False)],
        "/run/agbox-workspace/workspace.sh",
        "start",
    )
    text = " ".join(args)
    assert "--network none" in text
    assert "--cap-drop ALL" in text
    added = [args[i + 1] for i, a in enumerate(args) if a == "--cap-add"]
    assert sorted(added) == ["CHOWN", "SETGID", "SETUID"]
    assert "no-new-privileges:true" in text
    assert "type=volume,source=agbox-x_workspace,target=/Users/me/x" in text
    assert "type=bind,source=/state/in,target=/run/agbox-workspace/in,readonly" in text
    assert "type=bind,source=/state/out,target=/o" in args
    assert args[-3:] == [
        "agbox/x-claude:latest",
        "/run/agbox-workspace/workspace.sh",
        "start",
    ]


def test_the_helper_refuses_paths_mount_options_would_split() -> None:
    with pytest.raises(cfg.ConfigError, match="commas"):
        docker.helper_command("i", "v", "/Users/me/a,b", [], "/s", "start")


def test_spellings_are_not_checked_for_a_clone(root: Path) -> None:
    isolate(root)
    edit_config(
        root, "    - secrets/\n", "    - secrets/\n    - .env.production-long-name\n"
    )
    generate.check_spellings(cfg.load(root))  # no refusal: the volume tells case apart


def test_isolated_covers_the_clones_rules_with_this_machines(root: Path) -> None:
    (root / rules.RULES_NAME).write_text("rules")
    isolate(root)
    config, doc = compose(root)
    path = str(root / rules.RULES_NAME)
    assert {"type": "bind", "source": path, "target": path, "read_only": True} in (
        doc["services"]["claude"]["volumes"]
    )
    # Docker may have to make it in the clone: the helper hands it over.
    assert rules.RULES_NAME in workspace.mountpoints(config)


def test_a_linked_rules_file_is_neither_mounted_nor_handed_over(root: Path) -> None:
    outside = root.parent / "elsewhere.md"
    outside.write_text("theirs")
    (root / rules.RULES_NAME).symlink_to(outside)
    isolate(root)
    config, doc = compose(root)
    targets = [v["target"] for v in doc["services"]["claude"]["volumes"]]
    assert str(root / rules.RULES_NAME) not in targets
    assert rules.RULES_NAME not in workspace.mountpoints(config)


def test_a_session_end_fetches_only_for_an_isolated_workspace(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[bool, bool]] = []
    monkeypatch.setattr(
        workspace_cli,
        "fetch",
        lambda config, prune, hint=True: calls.append((prune, hint)) or 0,
    )
    workspace_cli.after_session(cfg.load(root))
    assert calls == []
    isolate(root)
    workspace_cli.after_session(cfg.load(root))
    # Never pruned: a branch the agent deleted stays here until you prune.
    assert calls == [(False, False)]


def test_a_failed_fetch_at_session_end_only_warns(
    root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fails(config: cfg.Config, prune: bool, hint: bool = True) -> int:
        raise AgboxError("the sandbox has no clone yet\x1b[2J")

    monkeypatch.setattr(workspace_cli, "fetch", fails)
    isolate(root)
    workspace_cli.after_session(cfg.load(root))
    err = capsys.readouterr().err
    assert "were not fetched" in err
    assert "`agbox fetch` tries again" in err
    assert "\x1b" not in err


def test_an_isolated_sandbox_relays_its_session_socket(root: Path) -> None:
    from agentic_sandboxes import sandbox_fetch, sessionrequests

    isolate(root)
    config = cfg.load(root)
    # Root reads the socket from your machine (DAC_OVERRIDE) in a folder it
    # makes its own (CHOWN), before the agent's user takes over.
    assert {"CHOWN", "DAC_OVERRIDE"} <= set(generate.capabilities(config))
    entrypoint = generate.ENTRYPOINT_SH
    assert "@REQUESTS_" not in entrypoint
    assert (
        f"agbox-fetch --relay \\\n    {sessionrequests.TARGET} {sandbox_fetch.SOCKET}"
        in entrypoint
    )
