# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests against a real Docker: what the sandbox's boundary is once Docker
enforces it. Slow, and they need Docker running, so they run only when asked:
`scripts/test-docker` (AGBOX_DOCKER_TESTS=1). Everything they make is named
agboxtest-… and removed afterwards."""

from __future__ import annotations

import os
import secrets
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

if os.environ.get("AGBOX_DOCKER_TESTS") != "1":
    collect_ignore_glob = ["test_*.py"]

# Read before the tests move HOME: the Docker CLI finds its context (Docker
# Desktop's socket, say) there.
DOCKER_CONFIG = os.environ.get("DOCKER_CONFIG") or str(Path.home() / ".docker")

# Small, and what the sandbox's helper needs: sh, git, setpriv (util-linux in
# bookworm), GNU stat; python3 for agbox-fetch and a stand-in service; openssl
# and ca-certificates for security.api_tokens.
IMAGE = "agboxtest-boundary:2"
DOCKERFILE = """FROM debian:bookworm-slim
RUN apt-get update \\
 && apt-get install -y --no-install-recommends \\
    ca-certificates git openssl python3 \\
 && rm -rf /var/lib/apt/lists/*
"""


def docker(*args: str, check: bool = True, **kwargs: object) -> str:
    result = subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "DOCKER_CONFIG": DOCKER_CONFIG},
        **kwargs,  # type: ignore[arg-type]
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"docker {' '.join(args)} exited {result.returncode}:\n"
            f"{result.stdout}{result.stderr}"
        )
    return result.stdout + result.stderr


@pytest.fixture(autouse=True)
def real_docker(isolated_agbox_home: Path) -> Iterator[None]:
    """agbox's own docker calls reach the same Docker as the tests'."""
    os.environ["DOCKER_CONFIG"] = DOCKER_CONFIG
    yield


@pytest.fixture(scope="session")
def image() -> str:
    docker("build", "--quiet", "-t", IMAGE, "-", input=DOCKERFILE)
    return IMAGE


@pytest.fixture
def unique() -> str:
    """A suffix for what one test names in Docker."""
    return secrets.token_hex(3)


@pytest.fixture
def cleanup() -> Iterator[list[list[str]]]:
    """Docker commands to run after the test, in order, whatever its
    outcome."""
    commands: list[list[str]] = []
    yield commands
    for command in commands:
        docker(*command, check=False)
