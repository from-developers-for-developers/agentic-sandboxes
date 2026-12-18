# SPDX-License-Identifier: GPL-3.0-or-later
"""An isolated workspace from the command line: the clone made or brought up
to date before a start, `agbox sync` and `agbox fetch` (see workspace.py)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from .. import approval, docker, generate, progress, startlock, workspace
from .. import config as cfg
from ..agents import Agent
from ..errors import AgboxError

# Where agbox was started (`-C DIR` or the current folder): the branch checked
# out there is the one the sandbox follows. Set by cli.main.
started_in: Path | None = None

SYNC_WHAT = ("all", "git", "files")

# Where a line for you goes: the terminal, or a list (agbox-fetch's answer).
Say = Callable[[str], None]


def _tell(line: str) -> None:
    print(f"agbox: {line}", file=sys.stderr)


def fill(config: cfg.Config, agent: Agent) -> None:
    """Before a start: make the clone, or bring your commits and sandbox.copy
    in. A sandbox of the folder already running keeps its checkout."""
    workspace.check_repository(config)
    workspace.make_folders(config)
    with startlock.workspace(config):
        inbound = workspace.prepare_inbound(
            config, started_in or config.root, git=True, files=True
        )
        for line in inbound.skipped:
            print(f"agbox: warning: remote {approval.shown(line)}", file=sys.stderr)
        image = generate.image_name(config, agent)
        if _running(config):
            _helper(config, image, workspace.SYNC_GIT)
            _helper(config, image, workspace.SYNC_FILES)
        else:
            _helper(config, image, workspace.START)
    _hint_ww(config)


def fetch(
    config: cfg.Config,
    prune: bool,
    hint: bool = True,
    say: Say = _tell,
    quiet: bool = False,
    agent: Agent | None = None,
) -> int:
    """`agbox fetch`: the agent's branches as agbox/<branch> here. quiet:
    the helper's output is not shown, only told through `say` when it fails;
    agent: whose image the helper runs in (None: the folder's default)."""
    image = _ready(config, "fetch", agent)
    with startlock.workspace(config):
        workspace.prepare_inbound(config, config.root, git=False, files=False)
        _helper(config, image, workspace.EXPORT, say, quiet)
        bundle = workspace.outbound_bundle(config)
        if bundle is None:  # the helper said why
            if prune:
                for name in workspace.drop_fetched(config):
                    say(f"- [deleted] {approval.shown(name)}")
            return 0
        try:
            with progress.step("fetching the sandbox's branches"):
                told = workspace.fetch(config, bundle, prune)
        finally:
            shutil.rmtree(workspace.transfer_dir(config) / "out", ignore_errors=True)
    for line in told.splitlines():
        if not line.startswith("From "):
            say(approval.shown(line.strip()))
    if not hint:
        return 0
    say(
        f"the sandbox's branches are {workspace.SANDBOX_NAMESPACE}/<branch> "
        "here: `git log`, `git diff` or `git switch -c NAME "
        f"{workspace.SANDBOX_NAMESPACE}/<branch>` them"
    )
    return 0


def fetch_for_session(config: cfg.Config, agent: Agent) -> list[str]:
    """A fetch agbox-fetch asked for while the session runs: nothing on the
    terminal the agent's session holds; the lines are its answer."""
    lines: list[str] = []
    with progress.silenced():
        fetch(
            config, prune=False, hint=False, say=lines.append, quiet=True, agent=agent
        )
    return lines


def after_session(config: cfg.Config) -> None:
    """When a session ends: what the agent committed, fetched as
    agbox/<branch> here, so it is there once you are back at your prompt. A
    failure only warns: `agbox fetch` tries again, and the commits stay in the
    clone meanwhile."""
    if not workspace.isolated(config):
        return
    try:
        fetch(config, prune=False, hint=False)
    except (AgboxError, OSError, subprocess.SubprocessError) as error:
        print(
            "agbox: warning: the sandbox's branches were not fetched "
            f"({approval.shown(str(error))}); `agbox fetch` tries again",
            file=sys.stderr,
        )


def sync(config: cfg.Config, what: str) -> int:
    """`agbox sync [git|files]`: your commits, sandbox.copy, or both, into the
    clone now. A running sandbox keeps its checkout: your newer commits wait
    at host/<branch> for the agent."""
    image = _ready(config, "sync")
    git, files = what in ("all", "git"), what in ("all", "files")
    workspace.check_repository(config)
    with startlock.workspace(config):
        workspace.prepare_inbound(
            config, started_in or config.root, git=git, files=files
        )
        running = _running(config)
        if git:
            _helper(config, image, workspace.SYNC_GIT if running else workspace.START)
        if files and (running or not git):
            _helper(config, image, workspace.SYNC_FILES)
    return 0


def _ready(config: cfg.Config, command: str, agent: Agent | None = None) -> str:
    """The image the helper runs in, for `agbox <command>` on a clone that
    exists."""
    if not workspace.isolated(config):
        raise AgboxError(
            f"`agbox {command}` is for an isolated workspace "
            "(`sandbox.workspace: isolated` in agbox.yaml); with a shared one "
            "the agent works in this folder itself"
        )
    docker.require_docker()
    from .sandbox import agent_for  # sandbox imports this module

    image = generate.image_name(config, agent or agent_for(config, None))
    if not docker.image_exists(image) or not docker.volume_exists(
        workspace.volume_name(config)
    ):
        raise AgboxError("the sandbox has no clone yet: start it once with `agbox`")
    return image


def _helper(
    config: cfg.Config,
    image: str,
    action: str,
    say: Say = _tell,
    quiet: bool = False,
) -> None:
    """Run the workspace helper; the caller holds the workspace lock."""
    transfer = workspace.transfer_dir(config)
    script = generate.write_workspace_script(config)
    args = docker.helper_command(
        image,
        workspace.volume_name(config),
        str(config.root),
        [
            (str(transfer / "in"), workspace.HELPER_IN, True),
            (str(transfer / "out"), workspace.HELPER_OUT, False),
            (str(script), workspace.HELPER_SCRIPT, True),
        ],
        workspace.HELPER_SCRIPT,
        action,
    )
    with progress.step(f"workspace: {action}"):
        code, output = docker.run_helper(args, quiet=quiet)
    for line in workspace.report(config):
        say(f"sandbox: {approval.shown(line)}")
    (transfer / "out" / workspace.REPORT_FILE).unlink(missing_ok=True)
    if code != 0:
        last = output.splitlines()[-1:] if output else []
        raise AgboxError(
            f"the sandbox's clone could not be brought up to date ({action}, exit "
            f"{code}); " + (approval.shown(last[0]) if last else "see above")
        )


def _running(config: cfg.Config) -> bool:
    project = generate.project_name(config)
    return any(docker.running_containers(project, name) for name in config.agents)


def _hint_ww(config: cfg.Config) -> None:
    """Once per folder: how ww here reads the sandbox's ww state."""
    if not workspace.ww_used(config):
        return
    marker = workspace.folder(config) / "ww-peer-hinted"
    if marker.exists() or marker.is_symlink():
        return
    print(
        "agbox: ww in the sandbox keeps its own state; to see its tasks here "
        f"(read-only) run once: {workspace.ww_peer_command(config)}\n"
        "agbox: and, once, `ww peer isolate` if this folder was shared with a "
        "sandbox before",
        file=sys.stderr,
    )
    marker.write_text("")
