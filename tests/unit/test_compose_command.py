# SPDX-License-Identifier: GPL-3.0-or-later
"""How agbox runs `docker compose`: from approved settings, nothing else in
the folder."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest import mock

from agentic_sandboxes import approval, docker, generate
from agentic_sandboxes import config as cfg
from agentic_sandboxes.cli import sandbox
from agentic_sandboxes.cli.sandbox import compose_command
from tests.helpers import commit, project


def test_compose_uses_the_approved_override_never_the_folders(tmp_path: Path) -> None:
    root = project(tmp_path)
    config = cfg.load(root)
    approval.approve(config)
    compose = config.state_dir / "compose.claude.yaml"
    command = compose_command(config, compose)
    assert str(root / cfg.OVERRIDE_NAME) not in command
    assert command.count("-f") == 1  # created after approval: not used
    (root / cfg.OVERRIDE_NAME).write_text("compose: {x-note: 1}\n")
    config = cfg.load(root)
    approval.approve(config)
    (root / cfg.OVERRIDE_NAME).write_text(
        "compose: {services: {claude: {privileged: true}}}\n"
    )
    command = compose_command(config, compose)
    copy = approval.store(config) / approval.APPROVED_COMPOSE
    assert command[command.index(str(compose)) + 1 :] == ["-f", str(copy)]
    assert copy.read_text() == "x-note: 1\n"  # the approved compose: alone


def test_compose_ignores_the_folders_env_and_names_its_project(
    tmp_path: Path,
) -> None:
    root = project(tmp_path)
    config = cfg.load(root)
    command = compose_command(config, config.state_dir / "compose.claude.yaml")
    assert command[command.index("--env-file") + 1] == str(config.state_dir / "empty")
    assert command[command.index("--project-name") + 1] == generate.project_name(config)
    assert command[command.index("--project-directory") + 1] == str(root)


LOCAL_ONLY = {
    "COMPOSE_EXPERIMENTAL_GIT_REMOTE": "false",
    "COMPOSE_EXPERIMENTAL_OCI_REMOTE": "false",
}


def assert_local_only(env: dict[str, str] | None) -> None:
    assert env is not None
    assert {k: env.get(k) for k in LOCAL_ONLY} == LOCAL_ONLY


def test_compose_config_loads_no_remote_include(tmp_path: Path, monkeypatch) -> None:
    # A remote include is fetched on the host with .env values in its URL.
    monkeypatch.setenv("COMPOSE_EXPERIMENTAL_GIT_REMOTE", "true")
    config = cfg.load(project(tmp_path))
    done = subprocess.CompletedProcess([], 0, stdout="{}", stderr="")
    with mock.patch.object(subprocess, "run", return_value=done) as run:
        docker.compose_config(config)
    args, kwargs = run.call_args
    assert args[0][:3] == ["docker", "compose", "config"]
    assert_local_only(kwargs["env"])
    assert kwargs["env"]["PATH"] == docker.os.environ["PATH"]


def test_build_service_loads_no_remote_include(tmp_path: Path) -> None:
    config = cfg.load(project(tmp_path))
    done = subprocess.CompletedProcess([], 0)
    with mock.patch.object(subprocess, "run", return_value=done) as run:
        docker._build_service(config, "p", "app", {"build": {"context": "."}})
    assert_local_only(run.call_args.kwargs["env"])


def test_sandbox_compose_loads_no_remote_include(tmp_path: Path) -> None:
    config = cfg.load(project(tmp_path))
    with mock.patch.object(subprocess, "call", return_value=0) as call:
        sandbox._compose(config, config.state_dir / "compose.claude.yaml", ["ps"])
    assert_local_only(call.call_args.kwargs["env"])


def test_a_build_needs_no_network_to_exist_yet(tmp_path: Path) -> None:
    # The services network is created at the first start, after the build.
    config = cfg.load(commit(project(tmp_path)))
    agent = mock.Mock()
    agent.name = "claude"
    with (
        mock.patch.object(
            sandbox, "_recipe", return_value=("base", "FROM x\n", "", {})
        ),
        mock.patch.object(docker, "resolve_network", return_value=None),
        mock.patch.object(docker, "services_network", return_value="agbox-x-services"),
        mock.patch.object(
            docker, "network_gateways", side_effect=AssertionError("inspected")
        ),
        mock.patch.object(generate, "write_all", return_value=tmp_path / "c.yaml"),
        mock.patch.object(generate, "image_name", return_value="img"),
        mock.patch.object(sandbox, "_compose", return_value=0),
    ):
        assert sandbox._build(config, agent) == 0
