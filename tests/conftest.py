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
        # Set where the tests run in a strict sandbox: the proxy's serve() would
        # take descriptor 4, here pytest-xdist's own pipe, for its egress log.
        os.environ.pop("AGBOX_OUTBOUND", None)
        yield tmp_path


@pytest.fixture(autouse=True)
def no_keychain() -> Iterator[None]:
    """Tokens are kept in files of the test's own home, as on Linux CI: the
    macOS Keychain is the user's, whatever HOME says. A test of the Keychain
    patches `Keychain.available` itself."""
    from agentic_sandboxes.providers.keychain import Keychain

    with patch.object(Keychain, "available", return_value=False):
        yield


@pytest.fixture(autouse=True)
def no_1password_app() -> Iterator[None]:
    """`agbox init` offers 1Password where its app is installed: never by
    what this machine has."""
    from agentic_sandboxes.providers.onepassword import OnePassword

    with patch.object(OnePassword, "_app", return_value=False):
        yield


@pytest.fixture(autouse=True)
def no_version_lookup() -> Iterator[None]:
    """No test asks the network for an agent's latest version."""
    from agentic_sandboxes import agentversion

    with patch.object(agentversion, "_fetch", side_effect=OSError("offline")):
        yield


@pytest.fixture(autouse=True)
def case_sensitive_folders() -> Iterator[None]:
    """Every folder of this machine counts as case-sensitive, as on Linux CI,
    so results do not depend on the disk the tests run on; a test that needs
    the other kind patches `hidden.case_insensitive` itself."""
    from agentic_sandboxes import hidden

    with patch.object(hidden, "case_insensitive", return_value=False):
        yield
