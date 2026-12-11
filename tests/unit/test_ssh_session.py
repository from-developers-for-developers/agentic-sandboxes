# SPDX-License-Identifier: GPL-3.0-or-later
"""The session start the sandbox image runs for SSH apps
(sandbox_ssh_session.py), run here as the image runs it: `python3 -I` on
its text, with a made-up sandbox environment."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest

SESSION = (
    Path(__file__).resolve().parents[2]
    / "src"
    / "agentic_sandboxes"
    / "sandbox_ssh_session.py"
)


def session(
    tmp_path: Path,
    args: list[str],
    stdin: bytes,
    environ: bytes | None = b"A=1\0",
    command: str = "echo from-sshd",
) -> subprocess.CompletedProcess[bytes]:
    where = tmp_path / "environ"
    if environ is not None:
        where.write_bytes(environ)
    script = tmp_path / "agbox-ssh-session"
    sftp = tmp_path / "sftp-server-path"
    sftp.write_text("/usr/lib/openssh/sftp-server\n")
    script.write_text(
        SESSION.read_text()
        .replace('"/proc/1/environ"', repr(str(where)))
        .replace('"/etc/agbox/ssh/sftp-server"', repr(str(sftp)))
    )
    return subprocess.run(
        [sys.executable, "-I", str(script), *args],
        input=stdin,
        capture_output=True,
        env={"PATH": "/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": command},
        timeout=30,
    )


def test_the_script_starts_as_the_image_starts_it() -> None:
    assert SESSION.read_text().startswith("#!/usr/bin/env python3\n")


def test_the_gateway_s_header_names_the_command_and_the_rest_is_its_input(
    tmp_path: Path,
) -> None:
    command = b"echo A=$A; cat"
    result = session(
        tmp_path, ["--from-gateway"], b"exec %d\n%sthe data" % (len(command), command)
    )
    assert result.returncode == 0, result.stderr
    # First its process group, for the gateway to stop it by.
    group, _, rest = result.stdout.partition(b"\n")
    assert int(group) > 1
    assert rest == b"A=1\nthe data"


def test_a_command_that_only_names_the_sftp_server_is_run(tmp_path: Path) -> None:
    command = "echo /usr/lib/openssh/sftp-server"
    result = session(tmp_path, [], b"", command=command)
    assert result.stdout == b"/usr/lib/openssh/sftp-server\n"


def test_the_script_parses_as_python_3_7() -> None:
    """The image's python3 may be old."""
    ast.parse(SESSION.read_text(), feature_version=(3, 7))


def test_sshd_s_command_comes_from_its_variable(tmp_path: Path) -> None:
    result = session(tmp_path, [], b"")
    assert result.stdout == b"from-sshd\n"


@pytest.mark.parametrize(
    "header", [b"run 3\nabc", b"exec x\n", b"exec 10\nshort", b"exec " + b"9" * 40]
)
def test_a_malformed_header_starts_nothing(tmp_path: Path, header: bytes) -> None:
    result = session(tmp_path, ["--from-gateway"], header)
    assert result.returncode == 1
    assert b"could not start" in result.stderr
    assert result.stdout == b""


def test_without_the_sandbox_s_environment_nothing_runs(tmp_path: Path) -> None:
    result = session(tmp_path, ["--from-gateway"], b"exec 7\necho hi", environ=None)
    assert result.returncode == 1
    assert b"environment can't be read" in result.stderr
    assert result.stdout == b""
