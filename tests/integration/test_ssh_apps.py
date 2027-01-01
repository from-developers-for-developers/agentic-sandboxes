# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox enable ssh` and the gateway, end to end with your ssh: a real
OpenSSH client connects through agbox's ProxyCommand; a stand-in `docker`
runs the sandbox's session start (sandbox_ssh_session.py) on this machine,
with a made-up sandbox environment."""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from agentic_sandboxes import cli, sshhost, sshlibs
from agentic_sandboxes import config as cfg
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.cli import sshconnect
from tests.helpers import project

SRC = Path(__file__).resolve().parents[2] / "src"
SESSION = SRC / "agentic_sandboxes" / "sandbox_ssh_session.py"
# Plainly fake: made up here, never a real token.
TOKEN = "sk-ant-oat01-" + "R" * 95


@pytest.fixture
def home(tmp_path: Path) -> Iterator[Path]:
    folder = tmp_path / "home"
    folder.mkdir()
    with mock.patch.dict(
        os.environ,
        {"HOME": str(folder), "XDG_DATA_HOME": str(tmp_path / "data")},
    ):
        yield folder


def agbox(root: Path, *args: str) -> int:
    return cli.main(["-C", str(root), *args])


def test_enable_without_a_terminal_needs_the_mode(
    tmp_path: Path, home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project(tmp_path)
    assert agbox(root, "enable", "ssh") == 1
    assert "--app-login" in capsys.readouterr().err
    assert cfg.find(root).ssh is None


def test_the_gateway_never_fetches_without_a_terminal(
    tmp_path: Path, home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project(tmp_path)
    with mock.patch.object(sshlibs, "install") as install:
        assert agbox(root, "enable", "ssh", "--gateway") == 1
    install.assert_not_called()
    assert "in a terminal" in capsys.readouterr().err
    assert cfg.find(root).ssh is None


def test_enable_then_disable(
    tmp_path: Path, home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project(tmp_path)
    with mock.patch("agentic_sandboxes.cli.sshconnect.running", return_value=False):
        assert agbox(root, "enable", "ssh", "--app-login") == 0
        assert "agbox-project" in capsys.readouterr().out
        assert cfg.find(root).ssh == cfg.SSH_APP_LOGIN
        assert agbox(root, "disable", "ssh") == 0
    assert cfg.find(root).ssh is None
    assert "Include" not in (home / ".ssh" / "config").read_text()


def _stand_in_docker(folder: Path, environ: Path) -> None:
    """`docker inspect` says it runs and its main process is `sleep`;
    `docker exec … python3 -I /usr/local/bin/agbox-ssh-session …` runs the
    session script's own text here, as the image would, reading `environ` as
    the sandbox's."""
    folder.mkdir()
    script = folder / "docker"
    script.write_text(
        f"""#!{sys.executable} -I
import os, sys
args = sys.argv[1:]
if args[0] == "inspect":
    print("0123456789abcdef" * 4 if "{{{{.Id}}}}" in args else "true")
    sys.exit(0)
assert args.pop(0) == "exec", args
cwd = "."
while args[0].startswith("-"):
    flag = args.pop(0)
    if flag in ("-u", "-e"):
        args.pop(0)
    elif flag == "-w":
        cwd = args.pop(0)
args.pop(0)  # the container
if args[:2] == ["sh", "-c"] and "pgrep" in args[2]:
    sys.exit(0)  # set up: the entrypoint's `sleep` runs
if args[0] == "sh":  # stopping a session's processes: they run here
    os.execvp("sh", args)
assert args[:3] == ["python3", "-I", "/usr/local/bin/agbox-ssh-session"], args
os.chdir(cwd)
source = open({str(SESSION)!r}).read().replace(
    '"/proc/1/environ"', repr({str(environ)!r}))
sys.argv = [args[2], *args[3:]]
os.environ.clear()
os.environ["PATH"] = "/usr/bin:/bin"
exec(compile(source, args[2], "exec"), {{"__name__": "__main__"}})
"""
    )
    script.chmod(0o755)


@pytest.fixture
def gateway(tmp_path: Path, home: Path) -> Iterator[tuple[Path, str, dict[str, str]]]:
    """A folder enabled with --gateway, its sandbox (stand-in) running and
    checked; the environment ssh runs in."""
    pytest.importorskip("paramiko")
    root = project(tmp_path)
    # The libraries as `agbox enable ssh --gateway` would have fetched them
    # (here, paramiko comes with the development environment).
    sshlibs.folder().mkdir(parents=True)
    (sshlibs.folder() / ".complete").write_text(sshlibs._fingerprint())
    environ = tmp_path / "environ"
    environ.write_bytes(b"FROM_SANDBOX=yes\0AGBOX_SET_UP=1\0")
    _stand_in_docker(tmp_path / "bin", environ)
    # No PYTHONPATH: the ProxyCommand finds agbox by itself.
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")} | {
        "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"
    }
    with mock.patch.dict(os.environ, {"PATH": env["PATH"]}):
        name = sshhost.enable(cfg.find(root), cfg.SSH_GATEWAY)
    config = cfg.find(root)
    agent = AGENTS["claude"]
    # Started by a connection and checked just now: used as it is.
    config.state_dir.mkdir(parents=True, exist_ok=True)
    sshconnect._started_file(config, agent).write_text("as started\n")
    sshconnect._checked_file(config, agent).touch()
    yield root, name, env


def ssh(home: Path, env: dict[str, str], *args: str, stdin: bytes = b"") -> Any:
    return subprocess.run(
        ["ssh", "-F", str(home / ".ssh" / "config"), *args],
        input=stdin,
        capture_output=True,
        env=env,
        timeout=60,
    )


@pytest.mark.skipif(not shutil.which("ssh"), reason="needs OpenSSH's client")
def test_the_gateway_swaps_the_apps_login_end_to_end(
    home: Path, gateway: tuple[Path, str, dict[str, str]]
) -> None:
    root, name, env = gateway
    result = ssh(
        home,
        env,
        name,
        f"echo cmd:{TOKEN}; echo env:$FROM_SANDBOX:${{AGBOX_SET_UP-unset}}; pwd; "
        "cat > got; echo err >&2; exit 7",
        stdin=f"stdin:{TOKEN}\n".encode(),
    )
    out = result.stdout.decode()
    assert result.returncode == 7, result.stderr.decode()
    assert TOKEN not in out
    assert "cmd:sk-ant-oat01-agbox-placeholder" in out
    assert "env:yes:unset" in out
    assert str(root) in out
    assert result.stderr.decode().strip().endswith("err")
    got = (root / "got").read_text()
    assert TOKEN not in got
    assert got.startswith("stdin:sk-ant-oat01-agbox-placeholder")
    assert len(got) == len(f"stdin:{TOKEN}\n")


@pytest.mark.skipif(not shutil.which("ssh"), reason="needs OpenSSH's client")
def test_the_gateway_refuses_forwarding_and_reports_signals(
    home: Path, gateway: tuple[Path, str, dict[str, str]]
) -> None:
    _, name, env = gateway
    forward = ssh(home, env, "-W", "127.0.0.1:22", name)
    assert forward.returncode != 0
    assert b"stdio forwarding failed" in forward.stderr, forward.stderr
    killed = ssh(home, env, name, "kill -TERM $$")
    assert killed.returncode == 128 + 15, killed.stderr


@pytest.mark.skipif(not shutil.which("ssh"), reason="needs OpenSSH's client")
@pytest.mark.parametrize("end", ["terminate", "kill"])
def test_a_session_s_processes_stop_with_the_connection(
    home: Path, gateway: tuple[Path, str, dict[str, str]], end: str
) -> None:
    """terminate: ssh ends as usual, hanging up on agbox (SIGHUP); kill: it
    can't, and agbox sees its input end."""
    _, name, env = gateway
    client = subprocess.Popen(
        ["ssh", "-F", str(home / ".ssh" / "config"), name, "sleep 300 & echo $!; wait"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert client.stdout is not None
    first = client.stdout.readline()
    if not first.strip().isdigit():
        client.kill()
        pytest.fail(f"no process number: {first!r} {client.communicate()}")
    background = int(first)
    os.kill(background, 0)  # it runs
    getattr(client, end)()  # the app goes away
    client.wait()
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if not _alive(background):
            return
        time.sleep(0.2)
    os.kill(background, signal.SIGKILL)
    pytest.fail("the session's background process outlived the connection")


@pytest.mark.skipif(not shutil.which("ssh"), reason="needs OpenSSH's client")
def test_a_server_started_in_the_background_outlives_its_session(
    home: Path, gateway: tuple[Path, str, dict[str, str]]
) -> None:
    """As Codex's app starts its server, also asking for a tunnel back to
    itself, which agbox's settings drop without failing the connection."""
    _, name, env = gateway
    result = ssh(
        home,
        env,
        *("-o", "ExitOnForwardFailure=yes", "-R", "0:127.0.0.1:9"),
        name,
        "nohup sleep 300 >/dev/null 2>&1 </dev/null & echo $!",
    )
    assert result.returncode == 0, result.stderr.decode()
    assert b"Allocated port" not in result.stderr
    server = int(result.stdout)
    try:
        time.sleep(3)  # a session cut short is stopped within 2 seconds
        assert _alive(server)
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(server, signal.SIGKILL)


def _alive(pid: int) -> bool:
    """Running, not just a zombie no one reaped yet."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    stat = Path(f"/proc/{pid}/stat")
    if stat.exists():
        with contextlib.suppress(OSError):
            return stat.read_text().rsplit(")", 1)[1].split()[0] != "Z"
    result = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True)
    state = result.stdout.strip()
    return bool(state) and not state.startswith(b"Z")
