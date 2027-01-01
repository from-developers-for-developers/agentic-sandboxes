# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox ssh-connect NAME`: one SSH connection of an app, started by your
ssh as the ProxyCommand of agbox's `Host NAME` block (see sshhost.py).

Its stdin and stdout are the SSH connection itself: nothing else may be
written to stdout, and nothing may read stdin before SSH does. It starts the
folder's app sandbox when none runs (with every check of a normal start; a
question it can't ask here refuses, and the message goes to stderr, which the
app shows), then:

- app-login: hands the connection to sshd in the sandbox (`docker exec`),
  which runs as the agent user, no port opened;
- gateway: speaks SSH itself on this machine (sshgateway.py) and passes each
  session on with the app's token swapped for the placeholder.

A sandbox that already runs is used only while it is what a start would
give now: each connection (at most every CHECK_SECONDS) asks the questions
of a start again (approved settings, build files; a change refuses until
`agbox approve`), and refuses with `agbox stop` once the
settings it started from or its image are no longer current. Nothing is
built during that check.

A login agbox renews on this machine (Codex's ChatGPT login) has no session's
agbox to renew it here: each connection hands the sandbox the current one, and
keeps it renewed until the connection ends.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import agentic_sandboxes

from .. import (
    approval,
    buildguard,
    chatgptlogin,
    docker,
    generate,
    loginkeeper,
    projects,
    sshhost,
    sshlibs,
    startlock,
)
from .. import config as cfg
from ..agents import Agent
from ..errors import AgboxError
from . import sandbox
from . import workspace as workspace_cli

SSHD = "/usr/sbin/sshd"
WAIT_SECONDS = 60
# With sandbox.setup, which runs before the sandbox is ready.
SETUP_WAIT_SECONDS = 30 * 60
# How long one check of the settings holds for the next connections: an app
# opens several at once.
CHECK_SECONDS = 30


def container_name(config: cfg.Config, agent: Agent) -> str:
    """The sandbox SSH apps use: one per folder and agent, kept running
    between connections until `agbox stop`."""
    return f"{generate.project_name(config)}-ssh-{agent.name}"


def app_sends_login(agent: Agent) -> bool:
    """Whether the agent's app sends its own login to the sandbox, so that how
    is yours to choose. Codex's uses the login it finds there, agbox's
    stand-in; an agent whose app isn't known is taken to send one."""
    return agent.credential is None or not agent.credential.opened


def _check_chosen(name: str, root: Path, agent: Agent) -> None:
    """Refuse an agent whose app sends its login when `agbox enable ssh` chose
    the mode without asking, for agents whose apps don't."""
    asked = cfg.ssh_hosts().get(name, {}).get("asked", True)
    if not asked and app_sends_login(agent):
        raise AgboxError(
            f"{name}: this folder starts {agent.title} now, whose app sends its "
            f"own login: run `agbox enable ssh` in {root} again to choose how"
        )


def command(name: str) -> int:
    with _stdout_to_stderr(), _stdin_closed():
        # Docker's folder is on PATH (the ProxyCommand puts it there), but
        # say so plainly if it isn't installed at all.
        docker.require_docker()
        root, mode = sshhost.lookup(name)
        config = cfg.find(root)
        if config.is_global or config.root != root:
            raise AgboxError(
                f"{name}: {root} has no settings of its own now; run "
                "`agbox enable ssh` in it again"
            )
        if config.ssh != mode:
            raise AgboxError(f"{name}: run `agbox enable ssh` in {root} again")
        agent = sandbox.agent_for(config, None)
        # It may have changed since `agbox enable ssh`.
        _check_chosen(name, root, agent)
        if mode == cfg.SSH_GATEWAY:
            sshlibs.load()
        with _start_not_cut_short(), _output_kept(config):
            container = ensure_running(config, agent)
            keeper = _login_kept(agent, container)
    if mode == cfg.SSH_GATEWAY:
        from .. import sshgateway  # needs the libraries agbox fetched

        with _until_the_end(keeper):
            return sshgateway.serve(config, agent, container)
    sshd = [
        "docker",
        "exec",
        "-i",
        "-u",
        "agent",
        container,
        SSHD,
        "-i",
        "-e",  # its messages to the app, not to a syslog there is none of
        "-f",
        f"{generate.SSH_DIR}/sshd_config",
    ]
    if keeper is None:
        os.execvp("docker", sshd)
        return 1  # not reached
    with _until_the_end(keeper):
        return _wait_for(sshd)


def _login_kept(agent: Agent, container: str) -> loginkeeper.Keeper | None:
    """Give the running sandbox the agent's login as it is now, renewed first
    if it must be, and what renews it from here on; None for a token that
    doesn't end."""
    if sandbox.renewed_login(agent) is None:
        return None
    login = chatgptlogin.current(agent.name)
    if not docker.give_login(container, chatgptlogin.parse(login).for_proxy()):
        raise AgboxError(
            f"the sandbox did not take {agent.title}'s login; run `agbox stop`, "
            "then connect again"
        )
    keeper = loginkeeper.Keeper(agent.name, login, lambda: [container])
    keeper.start()
    return keeper


@contextlib.contextmanager
def _until_the_end(keeper: loginkeeper.Keeper | None) -> Iterator[None]:
    """Renew the login while the connection lasts. ssh hangs up as it ends: a
    renewal under way is still stored, since a refresh token is good once."""
    try:
        yield
    finally:
        if keeper is not None:
            for number in (signal.SIGHUP, signal.SIGTERM):
                signal.signal(number, signal.SIG_IGN)
            keeper.stop()


def _wait_for(command: list[str]) -> int:
    """Run the connection's program on agbox's own stdin and stdout, and stop
    it when ssh hangs up."""

    process: subprocess.Popen[bytes] | None = None
    ended: list[int] = []

    def ending(number: int, frame: object) -> None:
        ended.append(number)
        # While the program is being started, nothing could stop it yet.
        if process is not None:
            raise SystemExit(128 + number)

    for number in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(number, ending)
    try:
        process = subprocess.Popen(command)
        if ended:
            raise SystemExit(128 + ended[0])
        return process.wait()
    finally:
        if process is not None and process.poll() is None:
            process.terminate()


@contextlib.contextmanager
def _output_kept(config: cfg.Config) -> Iterator[None]:
    """The start's output (agbox's and every program's it runs) goes through
    a pipe of agbox's own to ssh's stderr, and to a log in the folder's
    state: when the app gives up and closes stderr, nothing of the start
    fails writing, and what it said is still there."""
    sys.stderr.flush()
    saved = os.dup(2)
    reading, writing = os.pipe()
    config.state_dir.mkdir(parents=True, exist_ok=True)
    log = (config.state_dir / "ssh-start.log").open("wb")

    def copy() -> None:
        shown = True
        while data := os.read(reading, 65536):
            log.write(data)
            log.flush()
            if shown:
                try:
                    os.write(saved, data)
                except OSError:
                    shown = False  # the app is gone: the log keeps it

    thread = threading.Thread(target=copy, daemon=True)
    thread.start()
    os.dup2(writing, 2)
    os.dup2(writing, 1)  # stdout already goes where stderr did
    os.close(writing)
    try:
        yield
    finally:
        sys.stderr.flush()
        sys.stdout.flush()
        os.dup2(saved, 2)
        os.dup2(saved, 1)
        thread.join(timeout=5)
        os.close(reading)
        os.close(saved)
        log.close()


@contextlib.contextmanager
def _start_not_cut_short() -> Iterator[None]:
    """ssh hangs up on its ProxyCommand when the app gives up waiting (a
    first start builds the image): the start goes on to its end, so the next
    connection finds the sandbox ready instead of half started."""
    previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        yield
    finally:
        signal.signal(signal.SIGHUP, previous)


@contextlib.contextmanager
def _stdout_to_stderr() -> Iterator[None]:
    """Everything agbox and the programs it runs print goes to stderr: stdout
    is the SSH connection."""
    sys.stdout.flush()
    saved = os.dup(1)
    os.dup2(2, 1)
    try:
        yield
    finally:
        sys.stdout.flush()
        os.dup2(saved, 1)
        os.close(saved)


@contextlib.contextmanager
def _stdin_closed() -> Iterator[None]:
    """No program agbox runs while starting may read the SSH connection's
    first bytes: they read an empty stdin instead."""
    saved = os.dup(0)
    empty = os.open(os.devnull, os.O_RDONLY)
    os.dup2(empty, 0)
    os.close(empty)
    try:
        yield
    finally:
        os.dup2(saved, 0)
        os.close(saved)


def running(name: str) -> bool:
    result = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", name],
        capture_output=True,
        text=True,
    )
    return result.returncode == 0 and result.stdout.strip() == "true"


def _started_file(config: cfg.Config, agent: Agent) -> Path:
    """What the app sandbox was started from (settings), written before it
    starts: a sandbox running without it was started by something else."""
    return config.state_dir / f"ssh-started-{agent.name}"


def _checked_file(config: cfg.Config, agent: Agent) -> Path:
    return config.state_dir / f"ssh-checked-{agent.name}"


def settings_fingerprint(config: cfg.Config, agent: Agent) -> str:
    """What a start reads and hands over, beyond the folder's files: its
    settings as text (agbox.yaml, agbox.local.yaml, your global agbox.yaml,
    whose `auth` it uses), the mode, agbox's version, the tokens given to the
    sandbox (`agbox token set`, `agbox auth set`: a rotated or removed one
    must not stay in use; a password manager's by its reference alone, so no
    connection asks it) and the key your ssh logs in with. Files the agent
    makes in the folder (a clone, a new `.env`) are not settings and don't
    count. Only a hash is kept."""
    global_settings = cfg.settings_file(cfg.global_dir())
    record = {
        "texts": {name: text for name, text in sorted(config.texts.items())},
        "global": global_settings.read_text() if global_settings else None,
        "ssh": config.ssh,
        "agbox": agentic_sandboxes.__version__,
        "tokens": sandbox.handed_over(config, agent),
        "key": sandbox.ssh_client_key(config),
    }
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


def ensure_running(config: cfg.Config, agent: Agent) -> str:
    """The folder's app sandbox, started if it doesn't run, refused if it is
    no longer what a start would give. An app opens several connections at
    once: one of them starts or checks it, the others wait."""
    name = container_name(config, agent)
    with startlock.starting(config):
        if running(name):
            if not _started_file(config, agent).is_file():
                # Not started by this path to its end: start it again.
                print(f"agbox: restarting {name}", file=sys.stderr)
                _remove(config, agent, name)
            elif not _wait_ready(name, _wait_seconds(config)):
                _remove(config, agent, name)
            else:
                _check_current(config, agent, name)
                return name
        _start(config, agent, name)
        return name


def _check_current(config: cfg.Config, agent: Agent, name: str) -> None:
    checked = _checked_file(config, agent)
    with contextlib.suppress(OSError):
        if 0 <= time.time() - checked.stat().st_mtime < CHECK_SECONDS:
            return
    _ask_again(config)
    started = _started_file(config, agent).read_text().strip()
    reason = None
    if started != settings_fingerprint(config, agent):
        reason = "the folder's settings, a token or the SSH key changed"
    else:
        reason = sandbox._outdated(config, agent)
        if reason is None and _container_image(name) != docker.image_id(
            generate.image_name(config, agent)
        ):
            reason = "the sandbox image was rebuilt"
    if reason:
        raise AgboxError(
            f"the sandbox for SSH apps is out of date ({reason}): run "
            f"`agbox stop` in {config.root}, then connect again"
        )
    checked.touch()


def _ask_again(config: cfg.Config) -> None:
    """The questions of a start: here, with no one to answer, a change
    refuses (`agbox approve` in a terminal)."""
    approval.check(config, interactive=False, remotes=projects.remotes(config))
    buildguard.check(config, approval.store(config), interactive=False)


def _container_image(name: str) -> str | None:
    result = subprocess.run(
        ["docker", "inspect", "-f", "{{.Image}}", name],
        capture_output=True,
        text=True,
    )
    return result.stdout.strip() or None if result.returncode == 0 else None


def _start(config: cfg.Config, agent: Agent, name: str) -> None:
    print(f"agbox: starting the sandbox for SSH apps ({name})", file=sys.stderr)
    _checked_file(config, agent).unlink(missing_ok=True)
    _started_file(config, agent).unlink(missing_ok=True)
    try:
        with startlock.tokens_starting(config):
            compose = sandbox.prepare(config, agent)
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            _started_file(config, agent).write_text(
                settings_fingerprint(config, agent) + "\n"
            )
            code = subprocess.call(
                [
                    *sandbox.compose_command(config, compose),
                    "run",
                    "-d",
                    "--rm",
                    "--name",
                    name,
                    agent.name,
                    # A number every sleep takes (busybox's too), for ever.
                    "sleep",
                    "2147483647",
                ],
                env=docker.compose_env(),
            )
            if code != 0:
                raise AgboxError("the sandbox for SSH apps did not start; see above")
            if config.setup:
                print(
                    "agbox: waiting for sandbox.setup, if it has to run (the app "
                    "may give up: connect again when it is done)",
                    file=sys.stderr,
                )
            if not _wait_ready(name, _wait_seconds(config)):
                subprocess.run(["docker", "logs", "--tail", "20", name])
                raise AgboxError("the sandbox for SSH apps did not come up; see above")
    except BaseException:
        # Whatever stopped it: no container, no tokens left behind.
        _remove(config, agent, name)
        raise
    _checked_file(config, agent).touch()


def _wait_seconds(config: cfg.Config) -> int:
    return SETUP_WAIT_SECONDS if config.setup else WAIT_SECONDS


def _wait_ready(name: str, seconds: int) -> bool:
    deadline = time.monotonic() + seconds
    while not _ready(name):
        if not running(name) or time.monotonic() > deadline:
            return False
        time.sleep(0.5)
    return True


def _remove(config: cfg.Config, agent: Agent, name: str) -> None:
    """Take a sandbox that failed away, with what a stop does after it."""
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    _started_file(config, agent).unlink(missing_ok=True)
    _checked_file(config, agent).unlink(missing_ok=True)
    sandbox.drop_token(config, agent)


def stopped(config: cfg.Config, agent: Agent, fetch: bool) -> None:
    """After the app sandbox stopped: what a terminal session's end does
    (`fetch`: the agent's branches, as agbox/<branch> here)."""
    _started_file(config, agent).unlink(missing_ok=True)
    _checked_file(config, agent).unlink(missing_ok=True)
    if fetch:
        workspace_cli.after_session(config)
    sandbox.drop_token(config, agent)


# A `sleep` whose parent is agbox's entrypoint (its name cut to 15 letters).
READY = (
    'for p in $(pgrep -x sleep); do read -r _ _ _ parent _ < "/proc/$p/stat"'
    ' && [ "$(cat "/proc/$parent/comm")" = agbox-entrypoin ] && exit 0; done;'
    " exit 1"
)


def _ready(name: str) -> bool:
    """Set up: agbox's entrypoint starts the command (`sleep`) as its child
    only once the network rules and the proxy are in place, and sandbox.setup
    ran. Its parent is
    looked at, not PID 1, so a compose `init:` doesn't hide it."""
    result = subprocess.run(
        ["docker", "exec", "-u", "agent", name, "sh", "-c", READY],
        capture_output=True,
    )
    return result.returncode == 0
