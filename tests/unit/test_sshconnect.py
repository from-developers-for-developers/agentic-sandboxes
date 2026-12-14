# SPDX-License-Identifier: GPL-3.0-or-later
"""How a connection finds the folder's app sandbox: reused only when ready
and still what a start would give, checked without building; a failed start
leaves nothing behind; a stop waits for a start."""

from __future__ import annotations

import dataclasses
import io
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from agentic_sandboxes import config as cfg
from agentic_sandboxes import sshlibs, startlock
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.cli import ssh, sshconnect
from agentic_sandboxes.errors import AgboxError
from agentic_sandboxes.sshgateway import _Sessions
from tests.helpers import project

AGENT = AGENTS["claude"]


@dataclasses.dataclass
class Docker:
    """Stand-ins for what a start and a check ask Docker."""

    prepare: mock.MagicMock
    drop_token: mock.MagicMock
    running: mock.MagicMock
    ready: mock.MagicMock
    call: mock.MagicMock
    run: mock.MagicMock
    ask_again: mock.MagicMock
    outdated: mock.MagicMock
    image_id: mock.MagicMock
    container_image: mock.MagicMock


@pytest.fixture
def config(tmp_path: Path) -> cfg.Config:
    found = cfg.find(project(tmp_path))
    found.state_dir.mkdir(parents=True, exist_ok=True)
    return found


@pytest.fixture
def docker(tmp_path: Path) -> Iterator[Docker]:
    compose = tmp_path / "compose.yaml"
    compose.write_text("services: {}\n")
    with (
        mock.patch.object(sshconnect.sandbox, "prepare", return_value=compose) as p,
        mock.patch.object(sshconnect.sandbox, "drop_token") as d,
        mock.patch.object(sshconnect.sandbox, "_outdated", return_value=None) as o,
        mock.patch.object(sshconnect, "running") as r,
        mock.patch.object(sshconnect, "_ready", return_value=True) as ready,
        mock.patch.object(sshconnect, "_ask_again") as ask,
        mock.patch.object(sshconnect, "_container_image", return_value="sha:1") as ci,
        mock.patch.object(sshconnect.docker, "image_id", return_value="sha:1") as ii,
        mock.patch.object(sshconnect, "WAIT_SECONDS", 0.2),
        mock.patch("subprocess.call", return_value=0) as call,
        mock.patch("subprocess.run") as run,
        mock.patch("time.sleep"),
    ):
        yield Docker(p, d, r, ready, call, run, ask, o, ii, ci)


def started(config: cfg.Config, docker: Docker) -> None:
    docker.running.return_value = False
    sshconnect.ensure_running(config, AGENT)
    assert sshconnect._started_file(config, AGENT).is_file()
    for m in (docker.prepare, docker.call, docker.run, docker.ask_again):
        m.reset_mock()
    docker.running.return_value = True


def stale(config: cfg.Config) -> None:
    old = time.time() - 3600
    os.utime(sshconnect._checked_file(config, AGENT), (old, old))


def removed(config: cfg.Config, docker: Docker) -> bool:
    name = sshconnect.container_name(config, AGENT)
    return ["docker", "rm", "-f", name] in [
        c.args[0] for c in docker.run.call_args_list
    ]


def test_the_start_is_recorded_before_the_sandbox_runs(
    config: cfg.Config, docker: Docker
) -> None:
    """An app giving up mid-start leaves a record, not a sandbox that later
    reads as changed."""
    seen: list[bool] = []
    docker.call.side_effect = lambda *a, **k: (
        seen.append(sshconnect._started_file(config, AGENT).is_file()) or 0
    )
    docker.running.return_value = False
    sshconnect.ensure_running(config, AGENT)
    assert seen == [True]


def test_a_ready_sandbox_checked_just_now_is_used_as_it_is(
    config: cfg.Config, docker: Docker
) -> None:
    started(config, docker)
    sshconnect.ensure_running(config, AGENT)
    docker.prepare.assert_not_called()
    docker.ask_again.assert_not_called()
    docker.call.assert_not_called()


def test_a_check_asks_again_but_never_builds(
    config: cfg.Config, docker: Docker
) -> None:
    started(config, docker)
    stale(config)
    sshconnect.ensure_running(config, AGENT)
    docker.ask_again.assert_called_once()
    docker.prepare.assert_not_called()
    docker.call.assert_not_called()


def test_a_clock_set_back_doesn_t_skip_checks(
    config: cfg.Config, docker: Docker
) -> None:
    started(config, docker)
    future = time.time() + 3600
    os.utime(sshconnect._checked_file(config, AGENT), (future, future))
    sshconnect.ensure_running(config, AGENT)
    docker.ask_again.assert_called_once()


def test_changed_settings_refuse(config: cfg.Config, docker: Docker) -> None:
    started(config, docker)
    stale(config)
    changed = dataclasses.replace(
        config, texts={**config.texts, cfg.CONFIG_NAME: "changed"}
    )
    with pytest.raises(
        AgboxError, match="settings, a token or the SSH key changed.*agbox stop"
    ):
        sshconnect.ensure_running(changed, AGENT)


def test_a_check_never_asks_1password(config: cfg.Config) -> None:
    # Each read asks to approve it, and an app connects again and again.
    entry = cfg.Auth("atl", "s", config.root, token=True, op="op://V/Atl/credential")
    moved = dataclasses.replace(entry, op="op://V/Other/credential")
    with (
        mock.patch.object(sshconnect.sandbox.access, "used", return_value=[entry]),
        mock.patch("shutil.which", return_value="/usr/local/bin/op"),
        mock.patch("subprocess.run") as run,
    ):
        before = sshconnect.settings_fingerprint(config, AGENT)
        assert sshconnect.settings_fingerprint(config, AGENT) == before
        with mock.patch.object(sshconnect.sandbox.access, "used", return_value=[moved]):
            assert sshconnect.settings_fingerprint(config, AGENT) != before
    run.assert_not_called()


def test_files_the_agent_makes_are_not_settings(
    config: cfg.Config, docker: Docker
) -> None:
    started(config, docker)
    stale(config)
    (config.root / ".env").write_text("X=1\n")
    (config.root / "clone" / ".git" / "hooks").mkdir(parents=True)
    sshconnect.ensure_running(cfg.find(config.root), AGENT)


def test_an_image_out_of_date_refuses(config: cfg.Config, docker: Docker) -> None:
    started(config, docker)
    stale(config)
    docker.outdated.return_value = "the image recipe changed"
    with pytest.raises(AgboxError, match="recipe changed.*agbox stop"):
        sshconnect.ensure_running(config, AGENT)


def test_an_image_rebuilt_since_refuses(config: cfg.Config, docker: Docker) -> None:
    started(config, docker)
    stale(config)
    docker.image_id.return_value = "sha:2"
    with pytest.raises(AgboxError, match="rebuilt"):
        sshconnect.ensure_running(config, AGENT)


def test_a_sandbox_still_setting_up_is_waited_for(
    config: cfg.Config, docker: Docker
) -> None:
    started(config, docker)
    docker.ready.side_effect = [False, False, True]
    sshconnect.ensure_running(config, AGENT)
    assert not removed(config, docker)
    docker.call.assert_not_called()


def test_a_sandbox_that_never_gets_ready_is_started_again(
    config: cfg.Config, docker: Docker
) -> None:
    started(config, docker)
    docker.ready.side_effect = [False] * 1000 + [True]
    with mock.patch.object(sshconnect, "_wait_ready", side_effect=[False, True]):
        sshconnect.ensure_running(config, AGENT)
    assert removed(config, docker)
    docker.call.assert_called_once()


def test_a_sandbox_not_started_by_a_connection_is_started_again(
    config: cfg.Config, docker: Docker
) -> None:
    docker.running.return_value = True
    sshconnect.ensure_running(config, AGENT)
    assert removed(config, docker)
    docker.call.assert_called_once()


def test_a_failed_start_leaves_no_sandbox_and_no_token(
    config: cfg.Config, docker: Docker
) -> None:
    docker.running.return_value = False
    docker.call.return_value = 1
    with pytest.raises(AgboxError, match="did not start"):
        sshconnect.ensure_running(config, AGENT)
    docker.drop_token.assert_called_once_with(config, AGENT)
    assert not sshconnect._started_file(config, AGENT).exists()


def test_a_sandbox_that_never_comes_up_is_removed(
    config: cfg.Config, docker: Docker
) -> None:
    docker.running.return_value = False
    docker.ready.return_value = False
    with pytest.raises(AgboxError, match="did not come up"):
        sshconnect.ensure_running(config, AGENT)
    docker.drop_token.assert_called_once_with(config, AGENT)
    assert not sshconnect._started_file(config, AGENT).exists()


def test_stop_drops_the_tokens_even_when_nothing_runs(
    config: cfg.Config, docker: Docker
) -> None:
    docker.running.return_value = False
    with mock.patch("shutil.which", return_value="/usr/bin/docker"):
        assert ssh.stop(config) == 0
    docker.drop_token.assert_called_once_with(config, AGENT)


def test_a_stop_waits_for_a_start_and_says_whose(
    config: cfg.Config, capsys: pytest.CaptureFixture[str]
) -> None:
    holder = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import fcntl, os, sys, time; f = open(sys.argv[1], 'a+'); "
            "fcntl.flock(f, fcntl.LOCK_EX); f.write(f'{os.getpid()}\\n'); "
            "f.flush(); print('held', flush=True); time.sleep(1.5)",
            str(startlock._file(config, "start")),
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert holder.stdout is not None and holder.stdout.readline() == "held\n"
    began = time.monotonic()
    with startlock.starting(config):
        waited = time.monotonic() - began
    holder.wait(timeout=10)
    assert waited > 0.5  # until the holder let go
    assert f"process {holder.pid}" in capsys.readouterr().err


def test_a_start_s_tokens_are_never_removed_under_it(config: cfg.Config) -> None:
    token = sshconnect.generate.credential_file(config, AGENT)
    token.parent.mkdir(parents=True, exist_ok=True)
    token.write_text("sk-ant-oat01-test\n")
    with (
        mock.patch.object(
            sshconnect.sandbox.docker, "running_containers", return_value=[]
        ),
        startlock.tokens_starting(config),
    ):
        sshconnect.sandbox.drop_token(config, AGENT)  # a session ending meanwhile
        assert token.is_file()
    with mock.patch.object(
        sshconnect.sandbox.docker, "running_containers", return_value=[]
    ):
        sshconnect.sandbox.drop_token(config, AGENT)
    assert not token.exists()


def test_reset_keeps_the_locks(config: cfg.Config) -> None:
    assert config.state_dir not in startlock._file(config, "start").parents


def test_disable_stops_the_sandbox(config: cfg.Config) -> None:
    with mock.patch.object(ssh, "_stop_app_sandbox") as stop:
        ssh.disable(config)
    stop.assert_called_once_with(config, AGENT)


def test_switching_modes_stops_the_sandbox(config: cfg.Config, tmp_path: Path) -> None:
    with (
        mock.patch.dict(os.environ, {"HOME": str(tmp_path)}),
        mock.patch.object(ssh, "_stop_app_sandbox") as stop,
    ):
        ssh.enable(config, cfg.SSH_APP_LOGIN, interactive=False)
        stop.assert_called_once()  # a new key: the running one has the old
        stop.reset_mock()
        ssh.enable(cfg.find(config.root), cfg.SSH_APP_LOGIN, interactive=False)
        stop.assert_not_called()
        edited = config.root / cfg.CONFIG_NAME
        edited.write_text(
            edited.read_text().replace("  login: sandbox", "  login: host")
        )
        with mock.patch.object(ssh.sshlibs, "ensure"):
            ssh.enable(cfg.find(config.root), cfg.SSH_GATEWAY, interactive=False)
        stop.assert_called_once()


def test_nothing_reaches_the_connection_while_starting(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """Start-up output goes to stderr, and nothing it runs reads the app's
    first bytes."""
    read_end, write_end = os.pipe()
    os.write(write_end, b"SSH-2.0-client\r\n")
    os.close(write_end)
    saved = os.dup(0)
    os.dup2(read_end, 0)
    got: list[bytes] = []

    def start(*args: Any) -> str:
        os.write(1, b"start-up output\n")
        got.append(os.read(0, 100))
        return "container"

    config = cfg.find(project(tmp_path))
    try:
        with (
            mock.patch.object(sshconnect.docker, "require_docker"),
            mock.patch.object(
                sshconnect.sshhost, "lookup", return_value=(config.root, None)
            ),
            mock.patch.object(sshconnect, "ensure_running", side_effect=start),
            mock.patch("os.execvp") as execvp,
        ):
            sshconnect.command("agbox-project")
        execvp.assert_called_once()
        assert os.read(0, 100) == b"SSH-2.0-client\r\n"  # left for SSH
    finally:
        os.dup2(saved, 0)
        os.close(saved)
        os.close(read_end)
    assert got == [b""]
    out, err = capfd.readouterr()
    assert "start-up output" not in out
    assert "start-up output" in err


def test_the_gateway_s_libraries_are_checked_before_a_start(
    tmp_path: Path,
) -> None:
    root = project(tmp_path)
    (root / cfg.CONFIG_NAME).write_text(
        (root / cfg.CONFIG_NAME)
        .read_text()
        .replace("  login: sandbox", "  login: host")
    )
    config = dataclasses.replace(cfg.find(root), ssh=cfg.SSH_GATEWAY)
    with (
        mock.patch.object(sshconnect.docker, "require_docker"),
        mock.patch.object(
            sshconnect.sshhost, "lookup", return_value=(root, cfg.SSH_GATEWAY)
        ),
        mock.patch.object(sshconnect.cfg, "find", return_value=config),
        mock.patch.object(sshlibs, "load", side_effect=AgboxError("libraries missing")),
        mock.patch.object(sshconnect, "ensure_running") as start,
        pytest.raises(AgboxError, match="libraries missing"),
    ):
        sshconnect.command("agbox-project")
    start.assert_not_called()


def test_one_session_per_channel(config: cfg.Config) -> None:
    """A second request on a channel would read half of what it brings."""
    sessions = _Sessions(config, "container", [])
    channel = mock.MagicMock()
    channel.get_id.return_value = 7
    with (
        mock.patch("subprocess.Popen") as popen,
        mock.patch("threading.Thread"),
    ):
        assert sessions.start(channel, "exec", b"true")
        assert not sessions.start(channel, "exec", b"true")
        assert not sessions.start(channel, "shell", b"")
    popen.assert_called_once()


def test_libraries_fetched_for_other_pins_are_fetched_again(
    tmp_path: Path,
) -> None:
    with mock.patch.dict(os.environ, {"XDG_DATA_HOME": str(tmp_path)}):
        sshlibs.folder().mkdir(parents=True)
        (sshlibs.folder() / ".complete").write_text("an older list\n")
        assert not sshlibs._usable()
        (sshlibs.folder() / ".complete").write_text(sshlibs._fingerprint() + "\n")
        assert sshlibs._usable() == _importable("paramiko")


def _importable(name: str) -> bool:
    import importlib.util

    return importlib.util.find_spec(name) is not None


def test_pip_runs_isolated_away_from_the_folder(tmp_path: Path) -> None:
    calls: list[tuple[list[str], str | None]] = []

    def fake(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((args, str(kwargs.get("cwd"))))
        return subprocess.CompletedProcess(args, 1, "", "")

    with (
        mock.patch("subprocess.run", side_effect=fake),
        pytest.raises(AgboxError, match="pip is not available"),
    ):
        sshlibs.install(tmp_path / "libs")
    args, cwd = calls[0]
    assert args[1:4] == ["-I", "-m", "pip"]
    assert cwd != str(Path.cwd())


def test_the_gateway_refuses_everything_but_sessions(config: cfg.Config) -> None:
    paramiko = pytest.importorskip("paramiko")
    interface = _Sessions(config, "container", []).interface(paramiko)
    channel = mock.MagicMock()
    assert not interface.check_channel_env_request(channel, b"A", b"1")
    assert not interface.check_channel_pty_request(channel, "xterm", 80, 24, 0, 0, b"")
    assert not interface.check_channel_forward_agent_request(channel)
    assert not interface.check_channel_x11_request(channel, False, "", b"", 0)
    assert not interface.check_port_forward_request("127.0.0.1", 22)
    assert not interface.check_channel_subsystem_request(channel, "other")
    assert (
        interface.check_channel_request("direct-tcpip", 1)
        == paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
    )
    assert not interface.check_channel_exec_request(channel, b"echo \0 x")


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="needs /proc")
def test_ready_means_the_entrypoint_s_sleep_runs(tmp_path: Path) -> None:
    entrypoint = tmp_path / "agbox-entrypoint"  # as the image names it
    entrypoint.write_text("#!/bin/sh\nsleep 30 &\nwait\n")
    entrypoint.chmod(0o755)
    check = ["sh", "-c", sshconnect.READY]
    assert subprocess.run(check).returncode == 1
    running = subprocess.Popen([str(entrypoint)])
    try:
        deadline = time.monotonic() + 10
        while subprocess.run(check).returncode != 0:
            assert time.monotonic() < deadline, "never seen ready"
            time.sleep(0.1)
    finally:
        subprocess.run(["pkill", "-P", str(running.pid)])
        running.kill()
        running.wait()


def test_a_start_goes_on_when_the_app_closes_its_output(
    config: cfg.Config,
) -> None:
    reading, writing = os.pipe()
    saved = os.dup(2)
    os.dup2(writing, 2)
    os.close(writing)
    os.close(reading)  # the app is gone: writing to stderr would fail
    try:
        with sshconnect._output_kept(config):
            os.write(2, b"agbox: building\n")  # agbox's own (pytest has sys.stderr)
            subprocess.run(["sh", "-c", "echo from docker >&2"], check=True)
    finally:
        os.dup2(saved, 2)
        os.close(saved)
    log = (config.state_dir / "ssh-start.log").read_text()
    assert "agbox: building" in log
    assert "from docker" in log


def test_a_session_s_first_line_is_bounded(config: cfg.Config) -> None:
    sessions = _Sessions(config, "container", [])
    channel = mock.MagicMock()
    channel.get_id.return_value = 3
    channel.recv.return_value = b""
    process = mock.MagicMock()
    process.stdout = io.BufferedReader(io.BytesIO(b"9" * 10_000 + b"\n"))  # type: ignore[arg-type]
    process.stderr = io.BufferedReader(io.BytesIO(b""))  # type: ignore[arg-type]
    process.wait.return_value = 0
    session = sshconnect_session(process)
    sessions.live[3] = session
    sessions._run(channel, session, b"exec 0\n")
    assert session.group is None
    assert session.known.is_set()
    sent = b"".join(c.args[0] for c in channel.sendall.call_args_list)
    assert sent == b"9" * 10_000 + b"\n"  # passed on as output, not a number
    assert 3 not in sessions.live


def sshconnect_session(process: Any) -> Any:
    from agentic_sandboxes.sshgateway import _Session

    return _Session(process)
