# SPDX-License-Identifier: GPL-3.0-or-later
"""Test-suite isolation from the user's own configuration."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest

INHERITED_GIT_VARIABLES = (
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_DATE",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_DATE",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CEILING_DIRECTORIES",
)


@pytest.fixture(scope="session", autouse=True)
def isolated_git_configuration(
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[None]:
    """Keep test Git processes independent from the user's configuration."""
    config = tmp_path_factory.mktemp("git-config") / "global"
    config.write_text("[commit]\n\tgpgsign = false\n", encoding="utf-8")
    environment = {
        "GIT_CONFIG_GLOBAL": str(config),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    # Identity and repository variables outrank any configuration, so a shell
    # that sets them would author test commits or point Git at its own repo.
    # ``patch.dict`` restores the whole environment, the removed names too.
    with patch.dict(os.environ, environment):
        for name in INHERITED_GIT_VARIABLES:
            os.environ.pop(name, None)
        yield


@pytest.fixture(autouse=True)
def isolated_agbox_home(tmp_path: Path) -> Iterator[Path]:
    """Keep every test's approvals, outbound lists, global settings and state
    out of the user's own, and apart from every other test's; its home folder
    too, so `~/.ssh/config` is never the user's."""
    home = tmp_path / "home-of-the-test"
    home.mkdir()
    environment = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(tmp_path / "config-home"),
        "XDG_CACHE_HOME": str(tmp_path / "cache-home"),
    }
    with patch.dict(os.environ, environment):
        os.environ.pop("NO_COLOR", None)
        os.environ.pop("AGBOX_INSTANCE", None)  # the plain agbox, unless a test says
        yield tmp_path


@pytest.fixture(autouse=True)
def case_sensitive_folders(request: pytest.FixtureRequest) -> Iterator[None]:
    """Every folder counts as case-sensitive, as on Linux CI, so results do
    not depend on the disk the tests run on; a test that needs the other kind
    patches `spellings.case_insensitive` itself, and one marked `real_case`
    gets the real check."""
    from agentic_sandboxes import spellings

    if request.node.get_closest_marker("real_case"):
        yield
        return
    with patch.object(spellings, "case_insensitive", return_value=False):
        yield


@pytest.fixture(autouse=True)
def no_host_ssh_keys(request: pytest.FixtureRequest) -> Iterator[None]:
    """No SSH agent, key file or 1Password CLI of the machine the tests run
    on shows up in `agbox init`; a test that needs some patches them, and one
    marked `real_ssh_keys` gets the real lookups."""
    from agentic_sandboxes import sshkeys

    if request.node.get_closest_marker("real_ssh_keys"):
        yield
        return
    with (
        patch.object(sshkeys, "agents", return_value=[]),
        patch.object(sshkeys, "key_files", return_value=[]),
        patch.object(sshkeys, "onepassword_cli", return_value=False),
    ):
        yield
