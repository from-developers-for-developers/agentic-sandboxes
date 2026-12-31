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
    docker,
    generate,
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


def check_agent(agent: Agent) -> None:
    """Refuse an agent SSH apps can't use: the gateway has no placeholder to
    put in place of the login an app sends for it."""
    if agent.credential is not None and agent.credential.opened:
        raise AgboxError(f"SSH apps can't use {agent.title}'s sandbox yet")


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
        check_agent(agent)  # it may have changed since `agbox enable ssh`
        if mode == cfg.SSH_GATEWAY:
            sshlibs.load()
        with _start_not_cut_short(), _output_kept(config):
            container = ensure_running(config, agent)
    if mode == cfg.SSH_GATEWAY:
        from .. import sshgateway  # needs the libraries agbox fetched

        return sshgateway.serve(config, agent, container)
    os.execvp(
        "docker",
        [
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
        ],
    )
    return 1  # not reached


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
