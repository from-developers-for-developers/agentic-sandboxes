# SPDX-License-Identifier: GPL-3.0-or-later
"""agbox-fetch: a running isolated sandbox asks the agbox waiting for it to
fetch now, through a socket of that session's own."""

from __future__ import annotations

import shutil
import socket
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import pytest

from agentic_sandboxes import sandbox_fetch, sessionrequests
from agentic_sandboxes.agents import AGENTS
from agentic_sandboxes.errors import AgboxError


@pytest.fixture
def short() -> Iterator[Path]:
    """A folder with a path short enough for a socket on any system (pytest's
    own can pass macOS's 104 bytes)."""
    folder = Path(tempfile.mkdtemp(prefix="agbox-", dir="/tmp"))
    try:
        yield folder
    finally:
        shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture
def serve(short: Path) -> Iterator[Callable[..., sessionrequests.Server]]:
    servers: list[sessionrequests.Server] = []

    def make(
        action: sessionrequests.Action, min_interval: float = 0.0
    ) -> sessionrequests.Server:
        server = sessionrequests.Server(
            sessionrequests.socket_path(short), action, min_interval
        )
        server.start()
        servers.append(server)
        return server

    yield make
    for server in servers:
        server.stop()


def _raw(path: Path, data: bytes) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(10)
        connection.connect(str(path))
        connection.sendall(data)
        connection.shutdown(socket.SHUT_WR)
        answer = b""
        while chunk := connection.recv(4096):
            answer += chunk
    return answer.decode()


def test_a_fetch_is_run_and_its_lines_answered(
    serve: Callable[..., sessionrequests.Server],
) -> None:
    action = mock.MagicMock(return_value=["* [new branch] x -> agbox/x"])
    server = serve(action)
    assert sandbox_fetch.ask(str(server.path)) == (
        0,
        "ok\n* [new branch] x -> agbox/x",
    )
    action.assert_called_once_with()


def test_the_socket_is_yours_alone(
    serve: Callable[..., sessionrequests.Server],
) -> None:
    server = serve(mock.MagicMock(return_value=[]))
    # The folder keeps other users here out; the socket, any uid inside.
    assert stat.S_IMODE(server.path.stat().st_mode) == 0o666
    assert stat.S_IMODE(server.path.parent.stat().st_mode) == 0o700


@pytest.mark.parametrize(
    "request_", [b"fetch --prune\n", b"sync\n", b"", b"\n", b"FETCH\n"]
)
def test_only_fetch_is_taken(
    serve: Callable[..., sessionrequests.Server], request_: bytes
) -> None:
    action = mock.MagicMock(return_value=[])
    server = serve(action)
    assert _raw(server.path, request_).startswith("failed: agbox takes only `fetch`")
    action.assert_not_called()


def test_a_failed_fetch_says_why(
    serve: Callable[..., sessionrequests.Server],
) -> None:
    server = serve(mock.MagicMock(side_effect=AgboxError("no clone yet")))
    assert sandbox_fetch.ask(str(server.path)) == (1, "failed: no clone yet")


def test_an_unexpected_failure_tells_nothing_of_this_machine(
    serve: Callable[..., sessionrequests.Server],
) -> None:
    server = serve(mock.MagicMock(side_effect=OSError("/Users/you/secret: denied")))
    code, text = sandbox_fetch.ask(str(server.path))
    assert code == 1
    assert "/Users/you" not in text
    assert "`agbox fetch` on your machine says why" in text


def test_the_session_s_end_answers_whoever_waits(
    serve: Callable[..., sessionrequests.Server],
) -> None:
    running = threading.Event()
    go_on = threading.Event()

    def action() -> list[str]:
        running.set()
        assert go_on.wait(10)
        return ["done"]

    server = serve(action, min_interval=30.0)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(sandbox_fetch.ask, str(server.path))
        assert running.wait(10)
        waiting = pool.submit(sandbox_fetch.ask, str(server.path))
        time.sleep(0.2)
        stopping = pool.submit(server.stop)
        go_on.set()
        stopping.result(timeout=10)
        # The fetch that ran ends and answers; the next one never starts.
        assert first.result(timeout=10) == (0, "ok\ndone")
        assert waiting.result(timeout=10)[1].startswith("failed: the session is ending")


def test_more_connections_than_allowed_are_refused(
    serve: Callable[..., sessionrequests.Server],
) -> None:
    server = serve(mock.MagicMock(return_value=[]))
    idle = []
    try:
        # Connections that send nothing hold their places until they time out.
        for _ in range(sessionrequests.MAX_CLIENTS):
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            connection.connect(str(server.path))
            idle.append(connection)
        time.sleep(0.2)
        assert _raw(server.path, b"fetch\n").startswith("failed: too many requests")
    finally:
        for connection in idle:
            connection.close()


def test_requests_while_a_fetch_runs_make_one_more(
    serve: Callable[..., sessionrequests.Server],
) -> None:
    running = threading.Event()
    go_on = threading.Event()
    calls = 0

    def action() -> list[str]:
        nonlocal calls
        calls += 1
        running.set()
        assert go_on.wait(10)
        return [f"fetch {calls}"]

    # The interval after the first fetch gathers the five, however late.
    server = serve(action, min_interval=2.0)
    with ThreadPoolExecutor(max_workers=6) as pool:
        first = pool.submit(sandbox_fetch.ask, str(server.path))
        assert running.wait(10)
        later = [pool.submit(sandbox_fetch.ask, str(server.path)) for _ in range(5)]
        go_on.set()
        assert first.result() == (0, "ok\nfetch 1")
        # Each waits for a fetch that started after it asked: the second.
        assert {f.result() for f in later} == {(0, "ok\nfetch 2")}
    assert calls == 2


def test_a_fetch_starts_a_while_after_the_last_ended(
    serve: Callable[..., sessionrequests.Server],
) -> None:
    times: list[tuple[float, float]] = []

    def action() -> list[str]:
        began = time.monotonic()
        time.sleep(0.2)  # a slow fetch
        times.append((began, time.monotonic()))
        return []

    server = serve(action, min_interval=0.5)
    sandbox_fetch.ask(str(server.path))
    sandbox_fetch.ask(str(server.path))
    assert len(times) == 2
    assert times[1][0] - times[0][1] >= 0.5


def test_once_stopped_nothing_is_taken(
    serve: Callable[..., sessionrequests.Server],
) -> None:
    action = mock.MagicMock(return_value=[])
    server = serve(action)
    server.stop()
    assert not server.path.exists()
    code, text = sandbox_fetch.ask(str(server.path))
    assert code == 1
    assert text == sandbox_fetch.UNAVAILABLE
    action.assert_not_called()


def test_a_path_too_long_for_a_socket_is_refused(short: Path) -> None:
    server = sessionrequests.Server(short / ("x" * 120) / "1.sock", lambda: [])
    with pytest.raises(OSError, match="no path for a socket"):
        server.start()


def test_a_linked_folder_is_refused(short: Path) -> None:
    (short / "elsewhere").mkdir()
    (short / "requests").symlink_to(short / "elsewhere")
    server = sessionrequests.Server(sessionrequests.socket_path(short), lambda: [])
    with pytest.raises(OSError, match="symbolic link"):
        server.start()


def test_agbox_fetch_takes_no_arguments(capsys: pytest.CaptureFixture[str]) -> None:
    assert sandbox_fetch.main(["--prune"]) == 2
    assert "usage" in capsys.readouterr().err


def test_without_a_session_agbox_fetch_says_when_branches_come_out(
    short: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with mock.patch.object(sandbox_fetch, "SOCKET", str(short / "none.sock")):
        assert sandbox_fetch.main([]) == 1
    assert "fetched when the session ends" in capsys.readouterr().err


def test_the_container_gets_the_socket_where_the_relay_looks() -> None:
    assert sessionrequests.TARGET == sandbox_fetch.RELAY_UPSTREAM
    assert sessionrequests.TARGET != sandbox_fetch.SOCKET


# ---- the fetch it runs: nothing on the terminal the session holds


def test_a_session_s_fetch_shows_nothing_and_answers_its_lines(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes import config as cfg
    from agentic_sandboxes import docker, workspace
    from agentic_sandboxes.cli import workspace as workspace_cli

    config = cfg.Config(
        root=tmp_path, agents=["claude"], default_agent="claude", workspace="isolated"
    )

    def helper(args: list[str], quiet: bool = False) -> tuple[int, str]:
        assert quiet
        out = workspace.transfer_dir(config) / "out"
        (out / workspace.REPORT_FILE).write_text("1 uncommitted change(s) on x\n")
        return 0, "helper chatter"

    with (
        mock.patch.object(workspace_cli, "_ready", return_value="image"),
        mock.patch.object(workspace, "prepare_inbound", side_effect=_fresh(config)),
        mock.patch.object(docker, "run_helper", side_effect=helper),
        mock.patch.object(workspace, "outbound_bundle", return_value=Path("b")),
        mock.patch.object(
            workspace,
            "fetch",
            return_value="From b\n * [new branch] x -> agbox/x\n",
        ),
        mock.patch.dict("os.environ", {"AGBOX_VERBOSE": "1"}),
    ):
        lines = workspace_cli.fetch_for_session(config, AGENTS["claude"])
    assert lines == [
        "sandbox: 1 uncommitted change(s) on x",
        "* [new branch] x -> agbox/x",
    ]
    assert capsys.readouterr() == ("", "")


def test_a_session_s_failed_helper_says_its_last_line(tmp_path: Path) -> None:
    from agentic_sandboxes import config as cfg
    from agentic_sandboxes import docker, workspace
    from agentic_sandboxes.cli import workspace as workspace_cli

    config = cfg.Config(
        root=tmp_path, agents=["claude"], default_agent="claude", workspace="isolated"
    )
    with (
        mock.patch.object(workspace_cli, "_ready", return_value="image"),
        mock.patch.object(workspace, "prepare_inbound", side_effect=_fresh(config)),
        mock.patch.object(
            docker, "run_helper", return_value=(1, "first\nfatal: no space left")
        ),
        pytest.raises(AgboxError, match="fatal: no space left"),
    ):
        workspace_cli.fetch_for_session(config, AGENTS["claude"])


def _fresh(config: object) -> Callable[..., None]:
    from agentic_sandboxes import workspace

    def make(*_: object, **__: object) -> None:
        for name in ("in", "out"):
            (workspace.transfer_dir(config) / name).mkdir(  # type: ignore[arg-type]
                parents=True, exist_ok=True
            )

    return make


def test_only_an_isolated_session_listens(tmp_path: Path) -> None:
    from agentic_sandboxes import config as cfg
    from agentic_sandboxes.cli import sandbox

    shared = cfg.Config(root=tmp_path, agents=["claude"], default_agent="claude")
    assert sandbox._requests(shared, AGENTS["claude"]) is None


def test_a_session_whose_socket_can_t_be_made_still_starts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentic_sandboxes import config as cfg
    from agentic_sandboxes.cli import sandbox

    config = cfg.Config(
        root=tmp_path, agents=["claude"], default_agent="claude", workspace="isolated"
    )
    with mock.patch.object(
        sessionrequests, "socket_path", return_value=tmp_path / ("x" * 120)
    ):
        assert sandbox._requests(config, AGENTS["claude"]) is None
    assert "agbox-fetch won't work in this session" in capsys.readouterr().err


def _relayed(short: Path, server: sessionrequests.Server) -> Path:
    """The relay the entrypoint starts, in a thread, in front of `server`."""
    path = short / "relayed" / "requests.sock"
    threading.Thread(
        target=sandbox_fetch.relay, args=(str(server.path), str(path)), daemon=True
    ).start()
    for _ in range(100):
        if path.exists():
            break
        time.sleep(0.02)
    return path


def test_the_relay_passes_a_fetch_on_and_its_answer_back(
    serve: Callable[..., sessionrequests.Server], short: Path
) -> None:
    action = mock.MagicMock(return_value=["* [new branch] x -> agbox/x"])
    path = _relayed(short, serve(action))
    assert stat.S_IMODE(path.stat().st_mode) == 0o666
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o755
    assert sandbox_fetch.ask(str(path)) == (0, "ok\n* [new branch] x -> agbox/x")
    action.assert_called_once_with()


def test_the_relay_passes_on_nothing_it_is_sent(
    serve: Callable[..., sessionrequests.Server], short: Path
) -> None:
    """Whatever connects, one plain fetch goes on: never its own words."""
    action = mock.MagicMock(return_value=[])
    path = _relayed(short, serve(action))
    answer = _raw(path, b"push --force origin main\n")
    assert answer.startswith("ok")
    action.assert_called_once_with()


def test_the_relay_says_when_agbox_is_gone(short: Path) -> None:
    server = mock.MagicMock(path=short / "nobody.sock")
    path = _relayed(short, server)
    code, text = sandbox_fetch.ask(str(path))
    assert code == 1
    assert text.startswith(sandbox_fetch.UNAVAILABLE)
