# SPDX-License-Identifier: GPL-3.0-or-later
"""What the sandbox image is built from is what was approved."""

from __future__ import annotations

import io
import json
import re
import subprocess
import tarfile
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from agentic_sandboxes import approval, buildguard, docker
from agentic_sandboxes import config as cfg
from tests.helpers import project, touch

DOCKERFILE = "FROM debian:bookworm-slim\nRUN echo hi\n"


def set_image(root: Path, image: str) -> None:
    path = root / cfg.CONFIG_NAME
    text, count = re.subn(r"(?m)^  image:.*$", f"  image: {image}", path.read_text())
    assert count == 1
    path.write_text(text)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return project(tmp_path)


def dockerfile_config(root: Path) -> cfg.Config:
    touch(root, "Dockerfile", DOCKERFILE)
    set_image(root, "./Dockerfile")
    return cfg.load(root)


def compose(project_name: str, **services: dict[str, Any]) -> dict[str, Any]:
    return {"name": project_name, "services": services}


def test_a_dockerfile_is_approved_then_a_change_asks(root: Path) -> None:
    config = dockerfile_config(root)
    store = approval.store(config)
    with pytest.raises(cfg.ConfigError):
        buildguard.check(config, store, interactive=False)
    with mock.patch("builtins.input", return_value="y"):
        buildguard.check(config, store, interactive=True)
    buildguard.check(config, store, interactive=False)

    (root / "Dockerfile").write_text(DOCKERFILE + "COPY .env /e\n")
    with pytest.raises(cfg.ConfigError):
        buildguard.check(config, store, interactive=False)
    # What is built stays the approved text until the change is approved.
    assert buildguard.approved_dockerfile(config, store) == DOCKERFILE


def test_a_change_shows_a_diff(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = dockerfile_config(root)
    store = approval.store(config)
    buildguard.save(store, buildguard.inputs(config))
    (root / "Dockerfile").write_text(DOCKERFILE + "RUN curl x\n")
    with pytest.raises(cfg.ConfigError):
        buildguard.check(config, store, interactive=False)
    err = capsys.readouterr().err
    assert "    + RUN curl x\n" in err
    assert "1 of 1" in err


def test_nothing_to_approve_without_a_built_image(root: Path) -> None:
    config = cfg.load(root)
    buildguard.check(config, approval.store(config), interactive=False)


def test_an_unapproved_dockerfile_is_not_built(root: Path) -> None:
    config = dockerfile_config(root)
    with pytest.raises(cfg.ConfigError, match="not approved"):
        buildguard.approved_dockerfile(config, approval.store(config))


def test_the_build_context_leaves_out_hidden_files(root: Path) -> None:
    config = dockerfile_config(root)
    store = approval.store(config)
    buildguard.save(store, buildguard.inputs(config))
    touch(root, ".env", "TOKEN=x")
    touch(root, "secrets/k", "x")
    touch(root, "src/app.py", "print()")
    (root / "Dockerfile").write_text("FROM agent-changed\n")
    sent: dict[str, bytes] = {}

    def run(args: list[str], stdin: Any = None, **_: Any) -> Any:
        sent["tar"] = stdin.read()
        sent["args"] = json.dumps(args).encode()
        return subprocess.CompletedProcess(args, 0)

    with mock.patch.object(docker.subprocess, "run", side_effect=run):
        assert docker.resolve_base(cfg.load(root), build=True).startswith("agbox/")
    with tarfile.open(fileobj=io.BytesIO(sent["tar"])) as tar:
        names = set(tar.getnames())
        member = tar.extractfile(docker.CONTEXT_DOCKERFILE)
        assert member is not None
        built = member.read().decode()
    assert built == DOCKERFILE
    assert {"src", "src/app.py", "Dockerfile"} <= names
    assert not {".env", "secrets", "secrets/k"} & names
    assert docker.CONTEXT_DOCKERFILE in json.loads(sent["args"])


@pytest.mark.parametrize("key", ["ssh", "secrets", "additional_contexts"])
def test_build_options_that_pass_host_files_are_refused(root: Path, key: str) -> None:
    set_image(root, "service:app")
    config = cfg.load(root)
    project_data = compose("p", app={"build": {"context": str(root), key: ["default"]}})
    with (
        mock.patch.object(docker, "compose_config", return_value=project_data),
        pytest.raises(cfg.ConfigError, match=key),
    ):
        buildguard.inputs(config)


def test_a_service_build_and_the_project_name_are_approved(root: Path) -> None:
    set_image(root, "service:app")
    touch(root, "Dockerfile", DOCKERFILE)
    config = cfg.load(root)
    store = approval.store(config)
    spec = {"build": {"context": str(root), "dockerfile": "Dockerfile"}}
    with mock.patch.object(
        docker, "compose_config", return_value=compose("p", app=spec)
    ):
        buildguard.save(store, buildguard.inputs(config))
        buildguard.check(config, store, interactive=False)
    # A .env naming another project, a renamed image, an edited Dockerfile.
    changes = [
        compose("other", app=spec),
        compose("p", app={**spec, "image": "forced"}),
    ]
    for changed in changes:
        with (
            mock.patch.object(docker, "compose_config", return_value=changed),
            pytest.raises(cfg.ConfigError),
        ):
            buildguard.check(config, store, interactive=False)
    (root / "Dockerfile").write_text(DOCKERFILE + "COPY .env /e\n")
    with (
        mock.patch.object(
            docker, "compose_config", return_value=compose("p", app=spec)
        ),
        pytest.raises(cfg.ConfigError),
    ):
        buildguard.check(config, store, interactive=False)
    assert buildguard.approved_project(config, store) == "p"


def test_a_service_is_built_from_the_approved_spec_only(root: Path) -> None:
    set_image(root, "service:app")
    config = cfg.load(root)
    store = approval.store(config)
    spec = {"build": {"context": str(root), "dockerfile": "Dockerfile"}}
    with mock.patch.object(
        docker, "compose_config", return_value=compose("p", app=spec)
    ):
        buildguard.save(store, buildguard.inputs(config))
    calls: list[list[str]] = []
    with (
        mock.patch.object(docker, "compose_config", side_effect=AssertionError),
        mock.patch.object(docker, "image_exists", return_value=False),
        mock.patch.object(
            docker, "_run", side_effect=lambda args, **_: calls.append(args)
        ),
    ):
        assert docker.resolve_base(config, build=True) == "p-app"
    [args] = calls
    assert args[args.index("--project-name") + 1] == "p"
    assert args[args.index("--env-file") + 1] == str(config.state_dir / "empty")
    assert Path(args[args.index("--project-directory") + 1]) == config.state_dir
    built = json.loads(Path(args[args.index("-f") + 1]).read_text())
    assert built == {"services": {"app": spec}}


def test_services_reach_the_approved_project(root: Path) -> None:
    config = cfg.load(root)
    store = approval.store(config)
    with pytest.raises(cfg.ConfigError, match="not approved"):
        buildguard.approved_project(config, store)
    buildguard.save(store, {"compose project": "p"})
    assert buildguard.approved_project(config, store) == "p"


def test_escape_sequences_in_a_dockerfile_are_shown_not_run(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = dockerfile_config(root)
    store = approval.store(config)
    buildguard.save(store, buildguard.inputs(config))
    # \x1b[1A\x1b[2K would erase the line from the terminal before it is read.
    (root / "Dockerfile").write_text(DOCKERFILE + "RUN curl x\x1b[1A\x1b[2K‮\n")
    with pytest.raises(cfg.ConfigError):
        buildguard.check(config, store, interactive=False)
    err = capsys.readouterr().err
    assert "\x1b" not in err and "‮" not in err
    assert "+ RUN curl x\\x1b[1A\\x1b[2K\\u202e\n" in err


def test_a_dockerfile_through_a_link_in_the_folder_is_refused(
    root: Path, tmp_path: Path
) -> None:
    elsewhere = tmp_path / "elsewhere"
    touch(elsewhere, "Dockerfile", DOCKERFILE)
    (root / "docker").symlink_to(elsewhere)
    set_image(root, "./docker/Dockerfile")
    with pytest.raises(cfg.ConfigError, match="symbolic link"):
        buildguard.inputs(cfg.load(root))


def test_a_folder_file_named_like_the_approved_dockerfile_is_left_out(
    root: Path,
) -> None:
    config = dockerfile_config(root)
    buildguard.save(approval.store(config), buildguard.inputs(config))
    touch(root, docker.CONTEXT_DOCKERFILE, "FROM agent-written\n")
    sent: dict[str, bytes] = {}

    def run(args: list[str], stdin: Any = None, **_: Any) -> Any:
        sent["tar"] = stdin.read()
        return subprocess.CompletedProcess(args, 0)

    with mock.patch.object(docker.subprocess, "run", side_effect=run):
        docker.resolve_base(config, build=True)
    with tarfile.open(fileobj=io.BytesIO(sent["tar"])) as tar:
        members = [m for m in tar.getmembers() if m.name == docker.CONTEXT_DOCKERFILE]
        assert len(members) == 1
        member = tar.extractfile(members[0])
        assert member is not None
        assert member.read().decode() == DOCKERFILE
