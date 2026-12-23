# SPDX-License-Identifier: GPL-3.0-or-later
"""The SSH gateway of `agbox enable ssh --gateway`, on this machine.

ssh starts it as the ProxyCommand of agbox's `Host agbox-…` and speaks SSH
to it over a pipe: no port is opened, and only your own ssh can reach it. It
ends the app's SSH connection here, so it sees what the app sends in the
clear, and passes each session into the sandbox with `docker exec`, after a
tokenswap.Swapper has replaced the app's own login with the agent's
placeholder. The app's login never enters the sandbox; agbox's proxy there
adds your stored token (`agbox token set`).

Only sessions are served: a command, the SFTP server, or a shell (no
terminal: use `agbox bash` for one). Port, agent and X11 forwarding are
refused. Needs paramiko, which sshlibs.py fetches for it.
"""

from __future__ import annotations

import contextlib
import os
import re
import signal
import socket
import subprocess
import threading
from typing import IO, Any

from . import sshhost, sshlibs
from .agents import Agent
from .config import Config
from .errors import AgboxError
from .tokenswap import Rule, Swapper

# The session's first line: its process group's number.
GROUP = re.compile(rb"[0-9]{1,10}\n")
GROUP_LINE = 16
SESSION = ["python3", "-I", "/usr/local/bin/agbox-ssh-session", "--from-gateway"]
CHUNK = 32768


def host_key_file() -> Any:
    """Made by `agbox enable ssh --gateway`, never here: an app opens several
    connections at once."""
    path = sshhost.gateway_host_key()
    if not path.is_file():
        raise AgboxError(
            f"{path} is missing: run `agbox enable ssh --gateway` in a terminal"
        )
    return path


def rules(agent: Agent) -> list[Rule]:
    credential = agent.credential
    if credential is None or not credential.token_prefix:
        return []
    # Any of the kinds' placeholders would do: the proxy drops what the agent
    # sends and adds the stored secret.
    placeholder = credential.kinds[0].placeholder
    return [Rule(credential.token_prefix.encode(), placeholder.encode())]


def serve(config: Config, agent: Agent, container: str) -> int:
    sshlibs.load()
    import paramiko

    ours, theirs = socket.socketpair()
    threading.Thread(target=_stdin_to, args=(theirs,), daemon=True).start()
    threading.Thread(target=_to_stdout, args=(theirs,), daemon=True).start()
    transport = paramiko.Transport(ours)
    transport.add_server_key(paramiko.Ed25519Key(filename=str(host_key_file())))
    # By its ID: a session stopped late never reaches a container started
    # since under the same name.
    sessions = _Sessions(config, _container_id(container), rules(agent))
    # ssh hangs up on its ProxyCommand as it ends (the app quit, or closed
    # the connection): end here as below, stopping every session.
    for number in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(number, _ending)
    try:
        transport.start_server(server=sessions.interface(paramiko))
    except (paramiko.SSHException, EOFError) as error:
        transport.close()
        raise AgboxError(f"the SSH connection failed: {error}") from None
    # paramiko closes a channel once nothing refers to it: keep each one.
    channels = []
    try:
        while transport.is_active():
            channel = transport.accept(timeout=1)
            if channel is not None:
                channels.append(channel)
    finally:
        # Sessions end with the connection (a command the app left behind
        # is stopped, not left running in the sandbox unseen).
        sessions.stop()
        transport.close()
    return 0


def _ending(number: int, frame: Any) -> None:
    raise SystemExit(128 + number)


def _container_id(name: str) -> str:
    result = subprocess.run(
        ["docker", "inspect", "-f", "{{.Id}}", name],
        capture_output=True,
        text=True,
    )
    found = result.stdout.strip()
    if result.returncode != 0 or not re.fullmatch(r"[0-9a-f]{12,64}", found):
        raise AgboxError(f"the sandbox {name} is gone; connect again")
    return found


def _stdin_to(sock: socket.socket) -> None:
    try:
        while data := os.read(0, CHUNK):
            sock.sendall(data)
    except OSError:
        pass
    finally:
        _shut(sock, socket.SHUT_WR)


def _to_stdout(sock: socket.socket) -> None:
    try:
        while data := sock.recv(CHUNK):
            view = memoryview(data)
            while view:
                view = view[os.write(1, view) :]
    except OSError:
        pass
    finally:
        # ssh is gone: the connection ends here too, never blocks.
        _shut(sock, socket.SHUT_RDWR)


def _shut(sock: socket.socket, how: int) -> None:
    with contextlib.suppress(OSError):
        sock.shutdown(how)


class _Sessions:
    """The sessions of one connection, each a `docker exec` of agbox's
    session start in the sandbox."""

    def __init__(self, config: Config, container: str, rules: list[Rule]) -> None:
        self.config = config
        self.container = container
        self.rules = rules
        self.lock = threading.Lock()
        self.live: dict[int, _Session] = {}  # by channel id
        self.used: set[int] = set()  # channels that had their session

    def interface(self, paramiko: Any) -> Any:
        sessions = self

        class Interface(paramiko.ServerInterface):  # type: ignore[misc,unused-ignore]
            def get_allowed_auths(self, username: str) -> str:
                return "none,publickey"

            # Only your own ssh reaches the gateway (a pipe it started): there
            # is no one else to tell apart.
            def check_auth_none(self, username: str) -> int:
                return int(paramiko.AUTH_SUCCESSFUL)

            def check_auth_publickey(self, username: str, key: Any) -> int:
                return int(paramiko.AUTH_SUCCESSFUL)

            def check_channel_request(self, kind: str, chanid: int) -> int:
                if kind == "session":
                    return int(paramiko.OPEN_SUCCEEDED)
                return int(paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)

            def check_channel_exec_request(self, channel: Any, command: bytes) -> bool:
                if b"\0" in command:
                    return False  # no command line can hold it
                swapper = Swapper(sessions.rules)
                text = swapper.feed(command) + swapper.finish()
                return sessions.start(channel, "exec", text)

            def check_channel_subsystem_request(self, channel: Any, name: str) -> bool:
                if name != "sftp":
                    return False
                return sessions.start(channel, "sftp", b"")

            def check_channel_shell_request(self, channel: Any) -> bool:
                return sessions.start(channel, "shell", b"")

            def check_channel_pty_request(self, *args: Any) -> bool:
                return False

            def check_channel_env_request(self, *args: Any) -> bool:
                return False

            def check_channel_forward_agent_request(self, channel: Any) -> bool:
                return False

            def check_channel_x11_request(self, *args: Any) -> bool:
                return False

            def check_port_forward_request(self, address: str, port: int) -> bool:
                return False

            def check_channel_direct_tcpip_request(
                self, chanid: int, origin: Any, destination: Any
            ) -> int:
                return int(paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)

        return Interface()

    def start(self, channel: Any, kind: str, command: bytes) -> bool:
        """Start a session, one per channel (two would each swap half of
        what the channel brings). What it is goes first on its stdin (see
        sandbox_ssh_session.py), never on a command line here; that is
        written by the session's own thread, so a slow `docker exec` never
        holds up the connection's other channels."""
        with self.lock:
            if channel.get_id() in self.used:
                return False
            self.used.add(channel.get_id())
        exec_command = [
            "docker",
            "exec",
            "-i",
            "-u",
            "agent",
            "-w",
            str(self.config.root),
            self.container,
            *SESSION,
        ]
        try:
            process = subprocess.Popen(
                exec_command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError:
            return False
        session = _Session(process)
        with self.lock:
            self.live[channel.get_id()] = session
        header = b"%s %d\n%s" % (kind.encode(), len(command), command)
        threading.Thread(
            target=self._run, args=(channel, session, header), daemon=True
        ).start()
        return True

    def _run(self, channel: Any, session: _Session, header: bytes) -> None:
        process = session.process
        assert process.stdin and process.stdout and process.stderr
        try:
            try:
                process.stdin.write(header)
                process.stdin.flush()
                # The session's first line: its process group in the sandbox.
                first = process.stdout.readline(GROUP_LINE)
                if GROUP.fullmatch(first) and int(first) > 1:
                    session.group = int(first)
                elif first:
                    channel.sendall(first)  # it could not start: say why
            except (OSError, EOFError):
                pass
            finally:
                session.known.set()
            if session.ended:  # stopped while it started
                self._kill_group(session)
            self._serve(channel, session)
        finally:
            with self.lock:
                self.live.pop(channel.get_id(), None)
            with contextlib.suppress(Exception):
                channel.close()

    def _serve(self, channel: Any, session: _Session) -> None:
        process = session.process
        assert process.stdin and process.stdout and process.stderr
        inbound = threading.Thread(
            target=self._inbound, args=(channel, process.stdin), daemon=True
        )
        out = threading.Thread(
            target=_outbound, args=(process.stdout, channel.sendall), daemon=True
        )
        err = threading.Thread(
            target=_outbound, args=(process.stderr, channel.sendall_stderr), daemon=True
        )
        for thread in (inbound, out, err):
            thread.start()
        while True:
            try:
                code = process.wait(timeout=1)
                break
            except subprocess.TimeoutExpired:
                if channel.closed:
                    # The app closed it: the session ends with it.
                    self._end(session)
        out.join()
        err.join()
        # Ended by a signal: the status a shell would give.
        with contextlib.suppress(Exception):  # the app may be gone already
            channel.send_exit_status(code if code >= 0 else 128 - code)

    def _inbound(self, channel: Any, stdin: IO[bytes]) -> None:
        """What the app sends, with its login swapped, into the session."""
        swapper = Swapper(self.rules)
        try:
            while data := channel.recv(CHUNK):
                stdin.write(swapper.feed(data))
                stdin.flush()
            stdin.write(swapper.finish())
        except (OSError, EOFError):
            pass
        finally:
            with contextlib.suppress(OSError):
                stdin.close()

    def _end(self, session: _Session) -> None:
        """Stop a session's processes in the sandbox: stopping `docker exec`
        here would only close their input."""
        with self.lock:
            if session.ended:
                return
            session.ended = True
        self._kill_group(session)
        if session.process.poll() is None:
            session.process.terminate()

    def _kill_group(self, session: _Session) -> None:
        with self.lock:
            group, session.group = session.group, None  # once
        if group is None:
            return
        with contextlib.suppress(OSError):
            helper = subprocess.Popen(
                [
                    "docker",
                    "exec",
                    "-u",
                    "agent",
                    self.container,
                    "sh",
                    "-c",
                    # No `--`: dash's kill takes it for a number.
                    'kill -TERM "-$1" 2>/dev/null; sleep 2; '
                    'kill -KILL "-$1" 2>/dev/null; true',
                    "sh",
                    str(group),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                # Detached, so it outlives this connection's end.
                start_new_session=True,
            )
            threading.Thread(target=helper.wait, daemon=True).start()

    def stop(self) -> None:
        with self.lock:
            live = list(self.live.values())
        for session in live:
            # One that hasn't said its group yet gets a moment to.
            session.known.wait(timeout=2)
            self._end(session)


class _Session:
    def __init__(self, process: subprocess.Popen[bytes]) -> None:
        self.process = process
        self.group: int | None = None  # its process group, in the sandbox
        self.known = threading.Event()  # the group line was read (or not sent)
        self.ended = False


def _outbound(source: IO[bytes], send: Any) -> None:
    try:
        while data := source.read1(CHUNK):  # type: ignore[attr-defined]
            send(data)
    except Exception:  # noqa: BLE001 - the app may be gone already
        pass
