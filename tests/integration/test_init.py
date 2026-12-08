# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox init`, for a folder and globally, and what it leaves behind."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import approval, credentials, generate, sshkeys, wizard
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import initialization
from tests.helpers import ScriptedUI, edit_config, project, public_key, touch


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    home = (tmp_path / "home").resolve()
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    yield home


@pytest.fixture
def folder(home: Path) -> Path:
    """A folder without settings of its own, holding a secret."""
    folder = home / "work" / "notes"
    folder.mkdir(parents=True)
    touch(folder, ".env", "SECRET=1")
    return folder


def init_global() -> None:
    with mock.patch("sys.stdout"):
        assert initialization.init_global("claude") == 0


def test_init_counts_as_approval(tmp_path: Path) -> None:
    folder = tmp_path / "other"
    folder.mkdir()
    with mock.patch("sys.stdout"):
        initialization.init(folder, "claude")
    approval.check(cfg.load(folder), interactive=False)


def test_global_settings_apply_to_a_folder_without_its_own(
    home: Path, folder: Path
) -> None:
    init_global()
    config = cfg.find(folder)
    assert config.is_global
    assert config.root == folder
    assert config.config_dir == cfg.global_dir()
    # Nothing is written into the folder; one image, one login for all folders.
    assert folder not in config.state_dir.parents
    assert generate.image_name(config, CLAUDE) == "agbox/global-claude:latest"
    other = cfg.find(home / "work")
    assert generate.image_name(other, CLAUDE) == generate.image_name(config, CLAUDE)
    assert generate.project_name(other) != generate.project_name(config)
    path = generate.write_all(
        config, CLAUDE, dockerfile_text=None, networks=[], git_identity={}
    )
    doc = yaml.safe_load(path.read_text())
    assert doc["volumes"]["claude-home"] == {"name": "agbox-global-claude-home"}
    assert {
        "type": "bind",
        "source": str(config.state_dir / "empty"),
        "target": str(folder / ".env"),
        "read_only": True,
    } in doc["services"]["claude"]["volumes"]
    assert not (folder / ".agbox").exists()


def test_a_folder_with_its_own_settings_wins(folder: Path) -> None:
    init_global()
    cfg.create(folder, "claude")
    assert not cfg.find(folder / ".").is_global


@pytest.mark.usefixtures("folder")
def test_home_and_above_are_refused(home: Path) -> None:
    init_global()
    for place in (home, home.parent, Path("/")):
        with pytest.raises(cfg.ConfigError):
            cfg.find(place)


def test_project_only_settings_are_refused_globally(folder: Path) -> None:
    init_global()
    edit_config(cfg.global_dir(), "services: []", "services: [mysql]")
    with pytest.raises(cfg.ConfigError):
        cfg.find(folder)


def test_global_settings_are_approved_once_for_all_folders(
    home: Path, folder: Path
) -> None:
    init_global()
    approval.check(cfg.find(folder), interactive=False)
    approval.check(cfg.find(home / "work"), interactive=False)
    edit_config(cfg.global_dir(), "  - .env\n", "")
    with pytest.raises(cfg.ConfigError):
        approval.check(cfg.find(folder), interactive=False)


@pytest.mark.usefixtures("home")
def test_global_wizard_skips_project_steps() -> None:
    ui = ScriptedUI(wizard.GO_THROUGH, *[None] * 8)
    answers = wizard.run(cfg.global_dir(), ui, global_=True)
    assert answers is not None
    assert ui.steps == [
        "Git identity",
        "Agents",
        "Login",
        "Base image",
        "Internet",
        "Hidden files",
    ]
    assert ".env" in answers.hidden
    assert not answers.gitignore


KEY = sshkeys.parse_lines(public_key(b"k", "deploy"))[0]


def set_up_ssh(choice: wizard.SshChoice) -> wizard.Answers:
    answers = wizard.Answers(agents=["claude"], ssh=choice)
    initialization._set_up_ssh(ScriptedUI(), answers, choice, "app")  # type: ignore[arg-type]
    return answers


def test_a_key_of_another_agent_names_its_socket(home: Path, tmp_path: Path) -> None:
    agent = sshkeys.Agent(sshkeys.ONEPASSWORD, home / ".1password/agent.sock", False)
    answers = set_up_ssh(wizard.SshChoice("deploy", agent, KEY))
    assert answers.ssh_agent == [KEY.line]
    assert answers.ssh_agent_socket == "~/.1password/agent.sock"
    wizard.write(tmp_path, answers)
    config = cfg.load(tmp_path)
    assert config.ssh_agent == [KEY.line]
    assert config.ssh_agent_socket == "~/.1password/agent.sock"


def test_the_variables_agent_is_named_by_the_variable(
    home: Path, tmp_path: Path
) -> None:
    # macOS's own agent, while 1Password is the usual one: its path changes
    # at each login, so agbox.yaml names SSH_AUTH_SOCK instead.
    agent = sshkeys.Agent(
        sshkeys.YOUR_AGENT, Path("/private/tmp/launchd/Listeners"), False, True
    )
    answers = set_up_ssh(wizard.SshChoice("deploy", agent, KEY))
    assert answers.ssh_agent_socket == "SSH_AUTH_SOCK"
    wizard.write(tmp_path, answers)
    assert cfg.load(tmp_path).ssh_agent_socket == "SSH_AUTH_SOCK"


def test_a_key_file_is_added_to_the_agent_first(home: Path) -> None:
    agent = sshkeys.Agent(sshkeys.YOUR_AGENT, home / "agent.sock", True)
    choice = wizard.SshChoice("id_work", agent, KEY, key_file=home / "id_work")
    with mock.patch.object(sshkeys, "add_to_agent", return_value=True) as add:
        answers = set_up_ssh(choice)
    add.assert_called_once_with(home / "id_work", agent)
    assert answers.ssh_agent == [KEY.line]
    assert answers.ssh_agent_socket is None  # the usual agent: nothing to name
    with mock.patch.object(sshkeys, "add_to_agent", return_value=False):
        answers = set_up_ssh(choice)
    assert answers.ssh is None
    assert answers.ssh_agent == []


def test_a_new_key_is_made_in_1password_or_as_a_file(home: Path) -> None:
    onepassword = sshkeys.Agent(sshkeys.ONEPASSWORD, home / "op.sock", True)
    with mock.patch.object(sshkeys, "create_in_onepassword", return_value=KEY) as op:
        answers = set_up_ssh(wizard.SshChoice("new", onepassword))
    op.assert_called_once_with("agbox: app")
    assert answers.ssh_agent == [KEY.line]
    usual = sshkeys.Agent(sshkeys.YOUR_AGENT, home / "agent.sock", True)
    path = home / ".ssh/agbox-app"
    with (
        mock.patch.object(sshkeys, "create_file", return_value=KEY) as create,
        mock.patch.object(sshkeys, "add_to_agent", return_value=True),
    ):
        answers = set_up_ssh(wizard.SshChoice("new", usual, new_file=path))
    assert create.call_args.args[0] == path
    assert answers.ssh_agent == [KEY.line]


def test_the_token_is_offered_once_and_stored(home: Path) -> None:
    with (
        mock.patch("shutil.which", return_value=None),
        mock.patch("getpass.getpass", return_value="sk-ant-oat01-x\n"),
        mock.patch.object(credentials, "_keychain", return_value=False),
    ):
        initialization._offer_token(ScriptedUI(), "claude")  # type: ignore[arg-type]
        assert credentials.load("claude") == "sk-ant-oat01-x"
        with mock.patch("getpass.getpass") as again:
            initialization._offer_token(ScriptedUI(), "claude")  # type: ignore[arg-type]
        again.assert_not_called()


def test_the_git_token_is_offered_with_what_to_make(home: Path, tmp_path: Path) -> None:
    from agentic_sandboxes import gitrepos

    written: list[str] = []
    ui = ScriptedUI()
    ui.write = written.append  # type: ignore[method-assign]
    (tmp_path / "app").mkdir()
    config = cfg.load(project(tmp_path / "app"))
    remote = gitrepos.remote("bb", "https://bitbucket.org/team/app.git")
    assert remote.repo is not None
    name = gitrepos.token_name(config.folder_id, remote.repo)
    with (
        mock.patch.object(credentials, "_keychain", return_value=False),
        mock.patch("builtins.input", return_value=""),  # the default user
        mock.patch("getpass.getpass", return_value="test-token"),
    ):
        initialization._offer_git_token(ui, config, remote)  # type: ignore[arg-type]
        assert credentials.load(name) == "x-token-auth:test-token"
    assert any("repository or project access token" in line for line in written)
