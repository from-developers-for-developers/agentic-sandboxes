# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox enable ssh`, `agbox disable ssh` and `agbox stop`: the folder's
sandbox for apps that work over SSH (Claude's and Codex's desktop apps)."""

from __future__ import annotations

import dataclasses
import shutil
import subprocess
import sys

from .. import config as cfg
from .. import sshhost, sshlibs, startlock
from ..agents import Agent
from ..errors import AgboxError
from . import sandbox, sshconnect

MODES_HELP = f"""\
How should SSH apps (the Claude desktop app) reach this folder's sandbox?
  1. {cfg.SSH_APP_LOGIN}: the app's own Claude login goes into the sandbox, where
     the agent can read it until it expires. Nothing extra to install.
  2. {cfg.SSH_GATEWAY}: agbox speaks SSH on this machine and swaps the app's login
     for the placeholder; the sandbox uses your stored token (agbox token set).
     Fetches paramiko and its libraries the first time (asks first)."""


def enable(config: cfg.Config, mode: str | None, interactive: bool) -> int:
    agent = sandbox.agent_for(config, None)
    # No question when it makes no difference: no app here sends a login.
    asked = mode is not None or any(
        sshconnect.app_sends_login(each) for each in _agents(config)
    )
    if not asked:
        mode = cfg.SSH_APP_LOGIN
    if mode is None:
        if not interactive:
            raise AgboxError(
                f"say how: `agbox enable ssh --{cfg.SSH_APP_LOGIN}` or "
                f"`--{cfg.SSH_GATEWAY}`"
            )
        mode = _ask_mode()
    if mode == cfg.SSH_GATEWAY:
        if agent.credential is None:
            raise AgboxError(
                f"--{cfg.SSH_GATEWAY} keeps the app's login out of the sandbox, "
                f"which {agent.title} can't do without"
            )
        sshlibs.ensure(interactive)
    before = config.ssh
    key_before = _public_key()
    name = sshhost.enable(config, mode, asked)
    how = f" ({mode})" if asked else ""
    print(f"agbox: SSH apps reach this folder as `{name}`{how}")
    if not shutil.which("docker"):
        print(
            "agbox: warning: docker is not on PATH; install it, then run "
            "`agbox enable ssh` again so SSH apps find it",
            file=sys.stderr,
        )
    # Other folders' sandboxes with the old key are refused at their next
    # check (the key is part of what they started from).
    new_key = mode == cfg.SSH_APP_LOGIN and _public_key() != key_before
    if before != mode or new_key:
        # It runs with the other mode's settings, or the old key.
        for each in _agents(config):
            _stop_app_sandbox(dataclasses.replace(config, ssh=mode), each)
    if sshconnect.app_sends_login(agent):
        print(
            "agbox: Claude desktop app: Code > environment > SSH; host "
            f"{name}, folder {config.root}; the app's SSH setting must be OpenSSH"
        )
    else:
        print(
            f"agbox: {agent.title} desktop app: Settings > Connections; host "
            f"{name}, folder {config.root}"
        )
        print(
            "agbox: note: don't sign in to ChatGPT from the app for this host: "
            "that could put the login in the sandbox. To sign in again: "
            f"`agbox token setup {agent.name}`"
        )
    print(
        "agbox: the first connection builds the image and starts the sandbox; "
        "`agbox stop` stops it"
    )
    if mode == cfg.SSH_APP_LOGIN and sshconnect.app_sends_login(agent):
        print(
            "agbox: note: the app's Claude login is readable inside this sandbox "
            f"(`agbox enable ssh --{cfg.SSH_GATEWAY}` keeps it out)"
        )
    return 0


def _public_key() -> str | None:
    try:
        return sshhost.client_key().with_suffix(".pub").read_text()
    except OSError:
        return None


def _ask_mode() -> str:
    print(MODES_HELP)
    while True:
        try:
            answer = input("Choose 1 or 2 (Enter: cancel): ").strip()
        except EOFError:
            answer = ""
        if answer == "1":
            return cfg.SSH_APP_LOGIN
        if answer == "2":
            return cfg.SSH_GATEWAY
        if not answer:
            raise AgboxError("nothing changed")


def _agents(config: cfg.Config) -> list[Agent]:
    return [sandbox.known_agent(name) for name in config.agents]


def disable(config: cfg.Config) -> int:
    agents = _agents(config)  # before anything changes: an error stops here
    # Unregistered first: no connection starts it again once it is stopped.
    name, gone = sshhost.disable(config)
    for agent in agents:
        _stop_app_sandbox(config, agent)
    for other in gone:
        print(f"agbox: forgot `{other}`: its folder is gone or moved")
    if name is None:
        print("agbox: SSH apps were not enabled for this folder")
    else:
        print(f"agbox: `{name}` no longer reaches this folder")
    if not cfg.ssh_hosts():
        print(f"agbox: no agbox lines are left in {sshhost.user_config()}")
    return 0


def stop(config: cfg.Config) -> int:
    if not any([_stop_app_sandbox(config, agent) for agent in _agents(config)]):
        print("agbox: no sandbox for SSH apps runs here")
    return 0


def _stop_app_sandbox(config: cfg.Config, agent: Agent) -> bool:
    """Stop the folder's app sandbox, then what a session's end does: fetch
    the agent's branches, drop the tokens no sandbox needs (done even
    when none runs: a start cut short may have left them)."""
    name = sshconnect.container_name(config, agent)
    # Not while a connection starts it: its tokens would be taken away
    # between being written and being mounted.
    with startlock.starting(config):
        was_running = bool(shutil.which("docker")) and sshconnect.running(name)
        if was_running:
            print(f"agbox: stopping {name}", file=sys.stderr)
            subprocess.run(["docker", "stop", name], capture_output=True)
        sshconnect.stopped(config, agent, fetch=was_running)
    return was_running
