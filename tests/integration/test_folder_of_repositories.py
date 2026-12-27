# SPDX-License-Identifier: GPL-3.0-or-later
"""A folder of repositories: not a repository itself, it holds agbox.yaml and
each repository inside is a project, cloned at its own path; and `agbox init`
in a folder that is no repository."""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import approval, docker, generate, tui, wizard, workspace
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.cli import initialization
from agentic_sandboxes.cli import workspace as workspace_cli
from agentic_sandboxes.errors import AgboxError
from agentic_sandboxes.rules import RULES_NAME
from tests.helpers import ScriptedUI, commit, edit_config, touch

CLAUDE = AGENTS["claude"]


def git(where: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(where), *args], check=True, capture_output=True, text=True
    ).stdout


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    home = (tmp_path / "home").resolve()
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    yield home


@pytest.fixture
def work(tmp_path: Path) -> Path:
    """A folder holding two repositories with a commit, a plain folder, a
    hidden one and a link to a repository."""
    work = (tmp_path / "work").resolve()
    for name in ("api", "web"):
        commit(touch(work, f"{name}/README", name).parent)
    touch(work, "notes/todo.txt")
    commit(touch(work, ".dotfiles/x").parent)
    (work / "link").symlink_to(work / "api")
    return work


def folder_of(work: Path, *names: str) -> cfg.Config:
    cfg.create(work, "claude", projects=[{"path": f"./{n}"} for n in names])
    return cfg.load(work)


# ---- starting


def test_only_the_projects_are_cloned(work: Path) -> None:
    touch(work, RULES_NAME, "rules")
    touch(work, ".env", "SECRET=1")
    config = folder_of(work, "api", "web")
    assert not config.cloned
    workspace.check_repositories(config)
    clones = workspace.clones(config)
    assert [c.name for c in clones] == ["api", "web"]
    compose = yaml.safe_load(generate.compose_yaml(config, CLAUDE, [], {}))
    service = compose["services"]["claude"]
    targets = {v["target"]: v for v in service["volumes"]}
    # Nothing of the folder but its rules file, read-only.
    assert str(work) not in targets
    assert targets[str(work / RULES_NAME)]["read_only"]
    assert not [t for t in targets if t == str(work / ".env")]
    assert targets[str(work / "api")]["type"] == "volume"
    assert targets[str(work / "web")]["type"] == "volume"
    assert set(compose["volumes"]) >= {"workspace-api", "workspace-web"}
    assert "workspace" not in compose["volumes"]
    assert service["working_dir"] == str(work)
    assert not workspace.ww_used(config)


def test_the_folder_s_hidden_patterns_apply_from_it_too(work: Path) -> None:
    touch(work, "api/config/key.json", "{}")
    touch(work, "api/.env", "SECRET=1")
    commit(work / "api")
    config = folder_of(work, "api")
    edit_config(work, "    - .env\n", "    - .env\n    - api/config/key.json\n")
    config = cfg.load(work)
    covered = workspace.sandbox_covered(config, None)
    assert work / "api" / "config" / "key.json" in covered.files
    assert work / "api" / ".env" in covered.files
    # Uncommitted work leaves it out too.
    touch(work, "api/config/key.json", "{changed}")
    touch(work, "api/new.txt", "new")
    git(work / "api", "add", "-A")
    clone = workspace.clones(config)[0]
    patch = clone.transfer / "uncommitted.patch"
    patch.parent.mkdir(parents=True, exist_ok=True)
    workspace.uncommitted(clone, clone.root, patch)
    text = patch.read_text()
    assert "new.txt" in text
    assert "key.json" not in text


def test_a_folder_that_is_no_repository_needs_projects(work: Path) -> None:
    cfg.create(work, "claude")
    with pytest.raises(AgboxError, match="list them in `sandbox.projects`"):
        workspace.check_repositories(cfg.load(work))


def test_a_project_without_a_commit_stops_the_start(work: Path) -> None:
    (work / "empty").mkdir()
    git(work / "empty", "init", "-q")
    with pytest.raises(AgboxError, match="has none yet"):
        workspace.check_repositories(folder_of(work, "api", "empty"))


@pytest.mark.parametrize(
    ("entries", "message"),
    [
        ("    - path: .\n", "is, holds or is inside this project"),
        ("    - path: ./api\n    - path: ./api\n", "is, holds or is inside"),
        ("    - path: ./secrets\n", "hidden from the agent"),
    ],
)
def test_what_a_folder_of_repositories_refuses(
    work: Path, entries: str, message: str
) -> None:
    commit(touch(work, "secrets/README").parent)
    cfg.create(work, "claude")
    edit_config(work, "  projects: []\n", "  projects:\n" + entries)
    with pytest.raises(cfg.ConfigError, match=message):
        cfg.load(work)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("  copy: []\n", "  copy: [notes]\n", "sandbox.copy"),
        ("  replace: {}\n", "  replace: {.env: .env.x}\n", "security.replace"),
    ],
)
def test_nothing_goes_into_a_clone_it_has_not(
    work: Path, old: str, new: str, message: str
) -> None:
    folder_of(work, "api")
    edit_config(work, old, new)
    with pytest.raises(cfg.ConfigError, match=message):
        cfg.load(work)


def test_a_repository_s_projects_stay_beside_it(work: Path) -> None:
    git(work, "init", "-q")
    cfg.create(work, "claude")
    edit_config(work, "  projects: []\n", "  projects:\n    - path: ./api\n")
    with pytest.raises(cfg.ConfigError, match="inside this project's repository"):
        cfg.load(work)


def test_fetch_takes_each_project_s_branches(work: Path) -> None:
    config = folder_of(work, "api", "web")
    tried: list[str | None] = []

    def fetch_one(clone: workspace.Clone, *_: object) -> bool:
        tried.append(clone.name)
        return False

    with (
        mock.patch.object(workspace_cli, "_ready", return_value="image"),
        mock.patch.object(docker, "volume_exists", return_value=True),
        mock.patch.object(workspace_cli, "_fetch_one", side_effect=fetch_one),
    ):
        assert workspace_cli.fetch(config, prune=False, say=lambda _: None) == 0
    assert tried == ["api", "web"]


def test_the_sandbox_has_a_clone_once_its_first_project_has(work: Path) -> None:
    config = folder_of(work, "api", "web")
    first = workspace.clones(config)[0].volume
    with (
        mock.patch.object(docker, "require_docker"),
        mock.patch.object(docker, "image_exists", return_value=True),
        mock.patch.object(docker, "volume_exists", side_effect=lambda v: v == first),
    ):
        assert workspace_cli._ready(config)


# ---- agbox init


def test_init_yes_takes_every_repository(
    work: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(touch(work, "secrets/README").parent)  # hidden by default: left out
    assert initialization.init(work, "claude") == 0
    config = cfg.load(work)
    assert [p.name for p in config.projects] == ["api", "web"]
    assert [p.root for p in config.projects] == [work / "api", work / "web"]
    assert "a folder of repositories" in capsys.readouterr().out
    assert not (work / ".git").exists()
    approval.check(config, interactive=False)  # what init wrote is approved


def test_init_yes_in_a_plain_folder_leaves_git_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = (tmp_path / "plain").resolve()
    touch(folder, "notes.txt")
    assert initialization.init(folder, "claude") == 0
    assert not (folder / ".git").exists()
    out = capsys.readouterr().out
    assert "before the first start" in out
    assert "git init" in out


def interactive(root: Path, *answers: object) -> ScriptedUI:
    ui = ScriptedUI(*answers)
    with (
        mock.patch.object(tui, "Terminal", return_value=ui),
        mock.patch.object(docker, "checks", return_value=[]),
        mock.patch.object(initialization, "_offer_tokens"),
    ):
        assert initialization.init(root, "claude", interactive=True) == 0
    return ui


def test_init_lists_the_repositories_to_uncheck(work: Path) -> None:
    ui = interactive(work, lambda shown: [1], None, None)  # web only; use these
    assert ui.asked[0] == ("checkbox", (["api", "web"], [True, True]))
    assert ui.summary[0].startswith("projects   web")
    config = cfg.load(work)
    assert [p.name for p in config.projects] == ["web"]
    # The rules go into the repository, where its agent reads them.
    assert (work / "web" / RULES_NAME).is_file()
    assert RULES_NAME in (work / "web" / "CLAUDE.md").read_text()
    assert not (work / RULES_NAME).exists()
    assert not (work / "api" / RULES_NAME).exists()
    assert not (work / ".git").exists()


def test_init_names_two_repositories_of_one_name_apart(tmp_path: Path) -> None:
    entries = wizard.project_entries(tmp_path, ["My_App", "my-app"])
    assert entries == [{"path": "./My_App"}, {"path": "./my-app", "name": "my-app-2"}]


@pytest.fixture
def plain(tmp_path: Path) -> Path:
    folder = (tmp_path / "plain").resolve()
    touch(folder, "notes.txt", "notes")
    touch(folder, ".env", "SECRET=1")
    touch(folder, "keys/we[ir]d*.key", "KEY")
    return folder


def test_init_offers_a_first_commit_without_hidden_files(
    plain: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for variable in ("GIT_AUTHOR", "GIT_COMMITTER"):
        monkeypatch.setenv(f"{variable}_NAME", "Test")
        monkeypatch.setenv(f"{variable}_EMAIL", "test@example.invalid")
    interactive(
        plain, None, None, None
    )  # use these; permissions: no; make it a repository
    committed = git(plain, "ls-tree", "-r", "--name-only", "HEAD").split()
    assert "notes.txt" in committed
    assert cfg.CONFIG_NAME in committed
    assert ".gitignore" in committed
    assert ".env" not in committed
    assert not [f for f in committed if f.endswith(".key")]
    ignored = (plain / ".gitignore").read_text()
    assert "/.env\n" in ignored
    assert f"{cfg.OVERRIDE_NAME}\n" in ignored
    workspace.check_repositories(cfg.load(plain))


def test_declining_the_first_commit_leaves_git_alone(plain: Path) -> None:
    interactive(plain, None, None, False)
    assert not (plain / ".git").exists()
    assert (plain / cfg.CONFIG_NAME).is_file()


def test_a_hidden_file_git_keeps_tracking_stops_the_first_commit(
    tmp_path: Path,
) -> None:
    folder = (tmp_path / "plain").resolve()
    touch(folder, ".env", "SECRET=1")
    # A later line of yours can't bring it back: agbox's come last, but a
    # file git still lists is refused all the same.
    with (
        mock.patch.object(workspace, "_ignore_line", return_value="/nothing"),
        pytest.raises(AgboxError, match="nothing was committed"),
    ):
        workspace.first_commit(folder, [".env"], [])
    head = subprocess.run(
        ["git", "-C", str(folder), "rev-parse", "--verify", "--quiet", "HEAD"],
        capture_output=True,
        check=False,
    )
    assert head.returncode != 0


def test_global_settings_still_need_a_repository(work: Path) -> None:
    assert initialization.init_global("claude") == 0
    with pytest.raises(AgboxError, match="is not one"):
        workspace.check_repositories(cfg.find(work))
