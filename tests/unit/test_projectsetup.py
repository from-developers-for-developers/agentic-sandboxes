# SPDX-License-Identifier: GPL-3.0-or-later
"""sandbox.setup: what the host hands over, and the script that runs the
commands in the sandbox, run here as it runs there but for its paths."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import yaml

from agentic_sandboxes import config as cfg
from agentic_sandboxes import (
    generate,
    projectsetup,
    proposal,
    sandbox_project_setup,
    selfanalysis,
    wizard,
)
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.cli import sandbox, sshconnect
from tests.helpers import commit, edit_config, project, touch

CLAUDE = AGENTS["claude"]


class Sandbox:
    """A clone, and the script with its paths in a folder of the test's."""

    def __init__(self, tmp_path: Path) -> None:
        self.clone = tmp_path / "clone"
        self.clone.mkdir()
        touch(self.clone, "package-lock.json", "1\n")
        commit(self.clone)
        self.target = tmp_path / "project-setup.json"
        self.report = tmp_path / "report.log"
        text = generate.PROJECT_SETUP_PY
        for value, stand_in in (
            (sandbox_project_setup.TARGET, self.target),
            (sandbox_project_setup.REPORT, self.report),
        ):
            assert text.count(f'"{value}"') == 1
            text = text.replace(f'"{value}"', repr(str(stand_in)))
        self.script = tmp_path / "agbox-project-setup"
        self.script.write_text(text)

    def hand_over(self, *commands: str, **values: Any) -> None:
        data = {
            "commands": list(commands),
            "folder": str(self.clone),
            "clones": [str(self.clone)],
            "env": {},
            "image": "one",
            "busy": False,
        }
        self.target.write_text(json.dumps({**data, **values}))

    def command(self, *session: str) -> list[str]:
        return [sys.executable, "-I", str(self.script), *session]

    def start(
        self, *session: str, tell: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, **({sandbox_project_setup.TELL: tell} if tell else {})}
        return subprocess.run(
            self.command(*(session or ("echo", "session"))),
            capture_output=True,
            text=True,
            cwd=self.clone,
            env=env,
            timeout=60,
        )

    @property
    def runs(self) -> int:
        """How often `echo x >>.git/runs` ran."""
        path = self.clone / ".git" / "runs"
        return len(path.read_text().splitlines()) if path.exists() else 0


COUNT = "echo x >>.git/runs"


@pytest.fixture
def box(tmp_path: Path) -> Sandbox:
    return Sandbox(tmp_path)


def test_it_runs_the_first_time_then_only_after_a_change(box: Sandbox) -> None:
    box.hand_over(COUNT)
    first = box.start()
    assert first.stdout == "session\n"  # its own output goes to stderr
    assert COUNT in first.stderr
    again = box.start()
    assert (again.stdout, again.stderr) == ("session\n", "")
    assert box.runs == 1
    touch(box.clone, "README.md", "no dependency\n")
    commit(box.clone)
    box.start()
    assert box.runs == 1
    touch(box.clone, "package-lock.json", "2\n")
    box.start()
    assert box.runs == 2


@pytest.mark.parametrize(
    "change", [{"image": "two"}, {"env": {"APP_ENV": "testing"}}, {"commands": None}]
)
def test_what_else_makes_it_run_again(box: Sandbox, change: dict[str, Any]) -> None:
    box.hand_over(COUNT)
    box.start()
    if change == {"commands": None}:
        box.hand_over(COUNT, "true")
    else:
        box.hand_over(COUNT, **change)
    box.start()
    assert box.runs == 2


def test_a_script_a_command_names_counts_and_other_clones_do(
    box: Sandbox, tmp_path: Path
) -> None:
    script = touch(box.clone, "scripts/setup.sh", COUNT + "\n")
    other = tmp_path / "billing"
    other.mkdir()
    touch(other, "api/go.sum", "1\n")
    commit(other)
    values = {"clones": [str(box.clone), str(other)]}
    box.hand_over("sh ./scripts/setup.sh", **values)
    box.start()
    box.start()
    assert box.runs == 1
    script.write_text(COUNT + "\n# changed\n")
    box.start()
    assert box.runs == 2
    touch(other, "api/go.sum", "2\n")
    box.start()
    assert box.runs == 3


def test_a_lock_file_the_commands_write_does_not_run_them_again(box: Sandbox) -> None:
    box.hand_over("echo new >package-lock.json", COUNT)
    box.start()
    box.start()
    assert box.runs == 1


def test_the_commands_get_the_agents_variables_and_no_terminal(box: Sandbox) -> None:
    box.hand_over(
        'echo "$APP_ENV $PWD" >.git/seen; cat >>.git/seen', env={"APP_ENV": "testing"}
    )
    session = box.start("sh", "-c", 'echo "[$APP_ENV]"')
    assert (box.clone / ".git/seen").read_text() == f"testing {box.clone}\n"
    assert session.stdout == "[]\n"  # the session gets agent.env its own way


def test_a_failure_stops_the_rest_and_not_the_session(box: Sandbox) -> None:
    box.hand_over(COUNT, "echo no such package >&2; exit 3", "touch .git/after")
    result = box.start()
    assert (result.returncode, result.stdout) == (0, "session\n")
    assert "no such package" in result.stderr
    assert "ended with code 3" in result.stderr
    assert not (box.clone / ".git/after").exists()
    assert "no such package" in box.report.read_text()
    box.start()
    assert box.runs == 2  # tried again


def test_after_a_failure_old_files_do_not_count_as_set_up(box: Sandbox) -> None:
    box.hand_over(COUNT)
    box.start()
    box.hand_over(COUNT, "false")
    box.start()
    box.hand_over(COUNT)
    box.start()
    assert box.runs == 3


def test_the_agent_is_told_of_a_failure_in_its_message(box: Sandbox) -> None:
    box.hand_over("echo planted instructions; exit 3")
    told = box.start("echo", "/skill first start.", tell="add").stdout
    assert told.startswith("/skill first start. Also: the project's setup")
    assert "code 3" in told
    assert str(box.report) in told
    new = box.start("echo", "--continue", tell="new").stdout
    assert new.startswith("--continue /agbox-self-analysis the project's setup")
    # The output itself stays in the file; the command is the user's own.
    assert "\nplanted" not in told + new
    assert box.start("echo", "-p", "question").stdout == "-p question\n"


def test_the_message_is_the_one_agbox_starts_the_skill_with() -> None:
    assert selfanalysis.prompt("") == sandbox_project_setup.PROMPT


def test_the_session_does_not_see_how_it_was_told(box: Sandbox) -> None:
    box.hand_over("true")
    result = box.start("env", tell="new")
    assert sandbox_project_setup.TELL not in result.stdout


def test_another_session_at_work_is_left_alone(box: Sandbox) -> None:
    box.hand_over(COUNT, busy=True)
    result = box.start()
    assert result.stdout == "session\n"
    assert "another session" in result.stderr
    assert box.runs == 0
    box.hand_over(COUNT)
    box.start()
    box.hand_over(COUNT, busy=True)
    assert box.start().stderr == ""  # nothing to run: nothing to say


def test_a_background_process_does_not_hold_the_session_up(box: Sandbox) -> None:
    box.hand_over("sleep 30 & echo $! >.git/pid")
    began = time.monotonic()
    result = subprocess.run(
        box.command("echo", "session"),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        timeout=25,
    )
    os.kill(int((box.clone / ".git/pid").read_text()), signal.SIGKILL)
    assert result.stdout == "session\n"
    assert time.monotonic() - began < 20


def test_ctrl_c_skips_the_setup_and_starts_the_session(box: Sandbox) -> None:
    box.hand_over("touch .git/began; sleep 30", COUNT)
    process = subprocess.Popen(
        # As the entrypoint's shell leaves it: ignored, for a background job.
        ["sh", "-c", 'trap "" INT; exec "$@"', "sh", *box.command("echo", "session")],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        env={**os.environ, sandbox_project_setup.TELL: "new"},
    )
    deadline = time.monotonic() + 20
    while not (box.clone / ".git/began").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    os.killpg(process.pid, signal.SIGINT)
    out, err = process.communicate(timeout=20)
    assert (process.returncode, out) == (0, "session\n")  # your choice: not told
    assert "runs it again" in err
    assert box.runs == 0


def test_a_missing_file_never_stops_the_session(box: Sandbox) -> None:
    result = box.start()
    assert result.stdout == "session\n"
    assert "could not run" in result.stderr


# ---- the host's side


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = project(tmp_path)
    edit_config(root, "  setup: []", "  setup: [npm ci]")
    return commit(root)


def test_the_setting_is_a_list_of_commands(root: Path) -> None:
    config = cfg.load(root)
    assert config.setup == ["npm ci"]
    text = wizard.texts(wizard.current(config))[cfg.CONFIG_NAME]
    assert text is not None
    assert cfg.parse(text)["sandbox"]["setup"] == ["npm ci"]  # `agbox init` keeps it


def written(config: cfg.Config, **values: Any) -> dict[str, Any]:
    path = generate.write_all(config, CLAUDE, None, [], **values)
    service: dict[str, Any] = yaml.safe_load(path.read_text())["services"]["claude"]
    return service


def test_the_commands_are_mounted_read_only_out_of_the_environment(root: Path) -> None:
    edit_config(root, "  env: {}", "  env: {APP_ENV: testing}")
    config = cfg.load(root)
    service = written(config, setup_image="key", busy=True)
    [mount] = [
        v for v in service["volumes"] if v["target"] == sandbox_project_setup.TARGET
    ]
    assert mount["read_only"]
    assert json.loads(Path(mount["source"]).read_text()) == {
        "commands": ["npm ci"],
        "folder": str(root),
        "clones": [str(root)],
        "env": {"APP_ENV": "testing"},
        "image": "key",
        "busy": True,
    }
    assert "APP_ENV" not in service["environment"]
    assert projectsetup.FILE_NAME in (config.state_dir / ".dockerignore").read_text()


def test_without_the_setting_nothing_is_mounted(tmp_path: Path) -> None:
    config = cfg.load(commit(project(tmp_path)))
    targets = [v["target"] for v in written(config)["volumes"]]
    assert sandbox_project_setup.TARGET not in targets


def test_changing_the_commands_does_not_rebuild_the_image(root: Path) -> None:
    config = cfg.load(root)
    before = generate.dockerfile(config, CLAUDE, "debian:bookworm-slim")
    config.setup = ["make"]
    assert generate.dockerfile(config, CLAUDE, "debian:bookworm-slim") == before
    assert "COPY project_setup.py /usr/local/bin/agbox-project-setup" in before[0]
    with mock.patch.object(generate, "PROJECT_SETUP_PY", "changed"):
        changed = generate.dockerfile(config, CLAUDE, "debian:bookworm-slim")
    assert changed[1] != before[1]


def test_the_entrypoint_runs_it_as_the_agent_only() -> None:
    script = generate.ENTRYPOINT_SH
    assert "@PROJECT_SETUP_TARGET@" not in script
    # After the part root runs, which ends by starting the script again.
    assert script.index("agbox-project-setup") > script.index("unset AGBOX_SET_UP")
    assert script.count("agbox-project-setup") == 1


def test_an_agents_upgrade_does_not_run_it_again(root: Path) -> None:
    config = cfg.load(root)
    labels = {"agbox.base-id": "a", "agbox.value.NODE": "22", "agbox.recipe": "1"}
    key = projectsetup.image_key(config, labels)
    upgraded = {**labels, "agbox.recipe": "2", generate.VERSION_LABEL: "9"}
    assert projectsetup.image_key(config, upgraded) == key
    assert projectsetup.image_key(config, {**labels, "agbox.base-id": "b"}) != key
    node = {**labels, "agbox.value.NODE": "24"}
    assert projectsetup.image_key(config, node) != key


@pytest.mark.parametrize(
    ("analyse", "verify", "tell"),
    [(True, True, "add"), (False, True, "new"), (False, False, None)],
)
def test_only_the_agents_own_session_is_told(
    root: Path, analyse: bool, verify: bool, tell: str | None
) -> None:
    started: list[list[str]] = []

    def compose(config: cfg.Config, path: Path, args: list[str]) -> int:
        started.append(args)
        return 0

    with (
        mock.patch.object(sandbox, "prepare", return_value=Path("x")),
        mock.patch.object(sandbox, "_compose", compose),
        mock.patch.object(sandbox, "_requests", return_value=None),
        mock.patch.object(sandbox.workspace_cli, "after_session"),
    ):
        sandbox.run(
            cfg.load(root), CLAUDE, CLAUDE.command, analyse=analyse, verify=verify
        )
    [args] = started
    expected = f"{sandbox_project_setup.TELL}={tell}"
    assert (expected in args) == (tell is not None)
    assert ("--env" in args) == (tell is not None)
    if tell:
        assert args.index(expected) < args.index(CLAUDE.name)


def test_an_ssh_app_waits_longer_for_it(root: Path) -> None:
    config = cfg.load(root)
    assert sshconnect._wait_seconds(config) == sshconnect.SETUP_WAIT_SECONDS
    config.setup = []
    assert sshconnect._wait_seconds(config) == sshconnect.WAIT_SECONDS


def test_the_agent_can_propose_it(root: Path) -> None:
    config = cfg.load(root)
    folder = proposal.folder(config)
    folder.mkdir(parents=True)
    (folder / proposal.FILE_NAME).write_text(
        "setup:\n"
        "  - {command: npm ci, why: there already}\n"
        "  - {command: npm run build, why: the tests need dist/}\n"
    )
    found = proposal.read(config)
    assert found is not None
    assert [e.value for e in found.setup] == ["npm run build"]
    assert found.settings
    (change,) = proposal.changes(config, found)
    assert change.where.startswith("sandbox.setup in ")
    assert change.body == (("+", "npm run build"),)
    applied = proposal.apply(config, found)
    assert applied.config.setup == ["npm ci", "npm run build"]
    assert "sandbox.setup + `npm run build`" in applied.summary
    assert "npm run build  # the tests need dist/" in (
        (root / cfg.CONFIG_NAME).read_text()
    )
    assert proposal.undo(applied).setup == ["npm ci"]
