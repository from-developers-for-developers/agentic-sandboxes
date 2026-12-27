# SPDX-License-Identifier: GPL-3.0-or-later
"""The sandbox's workspace, a clone: its settings, the compose file it makes,
what it hides and the helper container's limits."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentic_sandboxes import config as cfg
from agentic_sandboxes import docker, generate, rules, workspace
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import workspace as workspace_cli
from agentic_sandboxes.errors import AgboxError
from tests.helpers import commit, edit_config, project, touch


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = project(tmp_path)
    touch(root, ".env", "SECRET=1")
    touch(root, "secrets/key.json")
    return commit(root)


def copy(root: Path, entries: str) -> None:
    edit_config(root, "  copy: []\n", f"  copy: {entries}\n")


def compose(root: Path) -> tuple[cfg.Config, dict[str, Any]]:
    config = cfg.load(root)
    text, _ = generate.dockerfile(config, CLAUDE, "debian:bookworm-slim")
    path = generate.write_all(
        config, CLAUDE, dockerfile_text=text, networks=[], git_identity={}
    )
    return config, yaml.safe_load(path.read_text())


def test_a_new_folder_says_the_agent_works_in_a_clone(root: Path) -> None:
    text = (root / cfg.CONFIG_NAME).read_text()
    assert "workspace" not in text
    assert "The agent works in a clone of this" in text
    assert cfg.load(root).copy == []


def test_copy_is_read_and_kept_by_a_rerun(root: Path) -> None:
    copy(root, '[conf/local.yml, "testdata/", conf/local.yml]')
    config = cfg.load(root)
    assert config.copy == ["conf/local.yml", "testdata"]
    text = cfg.render(["claude"], copy=config.copy)
    assert cfg.load(root, text=text).copy == ["conf/local.yml", "testdata"]


def test_a_shared_workspace_is_refused_with_how_to_move(root: Path) -> None:
    edit_config(root, "  copy: []\n", "  copy: []\n  workspace: shared\n")
    with pytest.raises(cfg.ConfigError) as error:
        cfg.load(root)
    message = str(error.value)
    assert str(root / cfg.CONFIG_NAME) in message
    assert "`sandbox.workspace: shared` is gone" in message
    assert "`git init`" in message
    assert "uncommitted" not in message


@pytest.mark.parametrize("value", ["sometimes", "[isolated]", "''"])
def test_any_other_workspace_is_refused(root: Path, value: str) -> None:
    edit_config(root, "  copy: []\n", f"  copy: []\n  workspace: {value}\n")
    with pytest.raises(cfg.ConfigError, match="`sandbox.workspace` is gone") as e:
        cfg.load(root)
    assert str(root / cfg.CONFIG_NAME) in str(e.value)
    assert "remove the line" in str(e.value)


@pytest.mark.parametrize(
    "entry", ["/etc/passwd", "../other", "a/../../b", ".git", ".git/config", "."]
)
def test_copy_stays_inside_the_folder_and_out_of_git(root: Path, entry: str) -> None:
    edit_config(root, "  copy: []\n", f'  copy: ["{entry}"]\n')
    with pytest.raises(cfg.ConfigError, match="sandbox.copy"):
        cfg.load(root)


def test_the_clone_is_mounted_not_the_folder(root: Path) -> None:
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


def test_ww_gets_its_own_side_state_and_read_only_cards(root: Path) -> None:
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


def test_the_clones_rules_are_covered_with_this_machines(root: Path) -> None:
    (root / rules.RULES_NAME).write_text("rules")
    config, doc = compose(root)
    path = str(root / rules.RULES_NAME)
    assert {"type": "bind", "source": path, "target": path, "read_only": True} in (
        doc["services"]["claude"]["volumes"]
    )
    # Docker may have to make it in the clone: the helper hands it over.
    found = workspace.covered(workspace.Clone.of(config), root)
    assert rules.RULES_NAME in workspace.mountpoints(config, found)


def test_a_linked_rules_file_is_neither_mounted_nor_handed_over(root: Path) -> None:
    outside = root.parent / "elsewhere.md"
    outside.write_text("theirs")
    (root / rules.RULES_NAME).symlink_to(outside)
    config, doc = compose(root)
    targets = [v["target"] for v in doc["services"]["claude"]["volumes"]]
    assert str(root / rules.RULES_NAME) not in targets
    found = workspace.covered(workspace.Clone.of(config), root)
    assert rules.RULES_NAME not in workspace.mountpoints(config, found)


def test_a_session_end_fetches(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[bool, bool]] = []
    monkeypatch.setattr(
        workspace_cli,
        "fetch",
        lambda config, prune, hint=True: calls.append((prune, hint)) or 0,
    )
    workspace_cli.after_session(cfg.load(root))
    # Never pruned: a branch the agent deleted stays here until you prune.
    assert calls == [(False, False)]


def test_a_failed_fetch_at_session_end_only_warns(
    root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fails(config: cfg.Config, prune: bool, hint: bool = True) -> int:
        raise AgboxError("the sandbox has no clone yet\x1b[2J")

    monkeypatch.setattr(workspace_cli, "fetch", fails)
    workspace_cli.after_session(cfg.load(root))
    err = capsys.readouterr().err
    assert "were not fetched" in err
    assert "`agbox fetch` tries again" in err
    assert "\x1b" not in err


def test_the_sandbox_relays_its_session_socket(root: Path) -> None:
    from agentic_sandboxes import sandbox_fetch, sessionrequests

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


# ---- what is hidden in the clone: found from git, not the folder


def targets(doc: dict[str, Any]) -> list[str]:
    return [v["target"] for v in doc["services"]["claude"]["volumes"]]


def commit_path(root: Path, rel: str) -> None:
    """Commit a file at `rel` without making it on this machine's disk."""

    def git(*args: str) -> str:
        result = subprocess.run(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
            + ["-C", str(root), *args],
            check=True,
            capture_output=True,
            text=True,
        )
        return result.stdout.strip()

    blob = git("rev-parse", "HEAD:.env")
    git("update-index", "--add", "--cacheinfo", f"100644,{blob},{rel}")
    git("commit", "-q", "-m", rel)


def test_only_what_the_commit_holds_is_hidden(root: Path) -> None:
    touch(root, "gone/.env")  # committed, then deleted: the clone has it
    commit(root, "more")
    # Another spelling, on the clone's disk: hidden too. Put straight into the
    # commit, since a disk that ignores case can't hold both.
    commit_path(root, "Secrets/a")
    (root / "gone" / ".env").unlink()
    touch(root, "later/.env")  # not committed: never in the clone
    config = cfg.load(root)
    found = workspace.covered(workspace.Clone.of(config), root)
    assert found.files == [root / ".env", root / "gone" / ".env"]
    assert found.dirs == [root / "Secrets", root / "secrets"]


def test_the_hidden_files_are_those_of_the_commit_checked_out(
    root: Path, tmp_path: Path
) -> None:
    other = tmp_path / "worktree"
    subprocess.run(
        ["git", "-C", str(root), "worktree", "add", "-q", "-b", "w", str(other)],
        check=True,
    )
    touch(other, "w/.env")
    commit(other, "on w")
    config = cfg.load(root)
    clone = workspace.Clone.of(config)
    assert root / "w" / ".env" not in workspace.covered(clone, root).files
    assert root / "w" / ".env" in workspace.covered(clone, other).files


def test_a_start_does_not_walk_the_folder(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentic_sandboxes import hidden

    def walk(*args: object) -> None:
        raise AssertionError("the folder was walked")

    monkeypatch.setattr(hidden, "resolve", walk)
    copy(root, "[conf]")
    touch(root, "conf/local.yml")
    config, doc = compose(root)
    assert str(root / ".env") in targets(doc)
    clone = workspace.Clone.of(config)
    workspace.prepare_inbound(clone, root, git=True, files=True)


def test_replace_shows_a_stand_in_in_the_clone(root: Path) -> None:
    touch(root, ".env.agbox", "APP_ENV=local")
    edit_config(root, "  replace: {}\n", "  replace:\n    .env: .env.agbox\n")
    config, doc = compose(root)
    volumes = doc["services"]["claude"]["volumes"]
    assert {
        "type": "bind",
        "source": str(root / ".env.agbox"),
        "target": str(root / ".env"),
        "read_only": True,
    } in volumes
    assert targets(doc).count(str(root / ".env")) == 1


def test_copy_leaves_out_what_is_hidden_inside_it(root: Path) -> None:
    copy(root, "[conf, notes.txt]")
    touch(root, "conf/local.yml", "ok")
    touch(root, "conf/.env", "SECRET=2")
    touch(root, "conf/secrets/k", "SECRET=3")
    touch(root, "conf/node_modules/p/x.js", "code")
    touch(root, "notes.txt", "notes")
    config = cfg.load(root)
    clone = workspace.Clone.of(config)
    inbound = workspace.prepare_inbound(clone, root, git=False, files=True)
    assert inbound.copied == ["conf", "notes.txt"]
    copied = clone.transfer / "in" / workspace.COPY_DIR
    assert sorted(
        p.relative_to(copied).as_posix() for p in copied.rglob("*") if p.is_file()
    ) == ["conf/local.yml", "conf/node_modules/p/x.js", "notes.txt"]


@pytest.mark.parametrize("entry", ["secrets", "secrets/key.json", ".env"])
def test_copy_of_a_hidden_entry_is_refused(root: Path, entry: str) -> None:
    copy(root, f"[{entry}]")
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError, match="hidden from the agent"):
        workspace.prepare_inbound(
            workspace.Clone.of(config), root, git=False, files=True
        )


def test_copy_through_a_link_is_refused(root: Path, tmp_path: Path) -> None:
    (tmp_path / "outside").mkdir()
    touch(tmp_path, "outside/x")
    (root / "linked").symlink_to(tmp_path / "outside")
    copy(root, "[linked/x]")
    config = cfg.load(root)
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        workspace.prepare_inbound(
            workspace.Clone.of(config), root, git=False, files=True
        )


def test_every_folder_must_be_a_repository_with_a_commit(tmp_path: Path) -> None:
    plain = project(tmp_path, "plain")
    with pytest.raises(AgboxError, match="run `git init` there and commit"):
        workspace.check_repositories(cfg.load(plain))
