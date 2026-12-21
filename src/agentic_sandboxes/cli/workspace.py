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
    """Before a start: make each clone, or bring your commits and
    sandbox.copy in. A sandbox of the folder already running keeps its
    checkouts."""
    clones = workspace.clones(config)
    for clone in clones:
        workspace.check_repository(clone)
    workspace.make_folders(config)
    image = generate.image_name(config, agent)
    with startlock.workspace(config):
        running = _running(config)
        for clone in clones:
            if running and docker.volume_exists(clone.volume):
                inbound = _git_in(clone, image, workspace.SYNC_GIT, files=True)
                _helper(clone, image, workspace.SYNC_FILES)
            else:
                # A project added since the sandbox started gets its clone
                # now; the running session sees it at its next start.
                inbound = _git_in(clone, image, workspace.START, files=True)
            for line in inbound.skipped:
                print(
                    f"agbox: warning: {clone.label}remote {approval.shown(line)}",
                    file=sys.stderr,
                )
    _hint_ww(config)


def _prepare(clone: workspace.Clone, git: bool, files: bool) -> workspace.Inbound:
    with progress.step(f"workspace: {clone.label}preparing what goes in"):
        return workspace.prepare_inbound(clone, _start(clone), git=git, files=files)


def _git_in(
    clone: workspace.Clone, image: str, action: str, files: bool
) -> workspace.Inbound:
    """Your commits into the clone with `action` (START or SYNC_GIT): only
    those it doesn't have yet, or all of them when it lost what those build
    on. The caller holds the workspace lock."""
    inbound = _prepare(clone, git=True, files=files)
    try:
        _helper(clone, image, action)
    except _NeedsEverythingError:
        workspace.forget_sent(clone)
        inbound = _prepare(clone, git=True, files=files)
        _helper(clone, image, action)
    workspace.remember_sent(clone, inbound)
    return inbound


def _start(clone: workspace.Clone) -> Path:
    """Whose checkout the clone follows: the main folder's where agbox
    started (a worktree of it, say); an added project's own folder."""
    return (started_in or clone.root) if clone.name is None else clone.root


def fetch(
    config: cfg.Config,
    prune: bool,
    hint: bool = True,
    say: Say = _tell,
    quiet: bool = False,
    agent: Agent | None = None,
) -> int:
    """`agbox fetch`: the agent's branches as agbox/<branch> here (in an
    added project's repository, under Clone.namespace). quiet: the
    helper's output is not shown, only told through `say` when it fails;
    agent: whose image the helper runs in (None: the folder's default)."""
    image = _ready(config, "fetch", agent)
    fetched: list[workspace.Clone] = []
    failed: list[str] = []
    with startlock.workspace(config):
        for clone in workspace.clones(config):
            if clone.name is not None and not docker.volume_exists(clone.volume):
                say(f"{clone.label}no clone yet: the next start makes it")
                continue
            # One clone that fails leaves the others to fetch.
            try:
                if _fetch_one(clone, image, prune, say, quiet):
                    fetched.append(clone)
            except AgboxError as error:
                failed.append(f"{clone.label}{error}")
    if failed:
        raise AgboxError("; ".join(failed))
    if not hint or not fetched:
        return 0
    for clone in fetched:
        where = f" in {clone.root}" if clone.name else " here"
        say(
            f"{clone.label}the sandbox's branches are {clone.namespace}/<branch>"
            f"{where}: `git log`, `git diff` or `git switch -c NAME "
            f"{clone.namespace}/<branch>` them"
        )
    return 0


def _fetch_one(
    clone: workspace.Clone, image: str, prune: bool, say: Say, quiet: bool
) -> bool:
    """One clone's branches, fetched; whether it had any. The caller holds
    the workspace lock."""
    workspace.prepare_inbound(clone, clone.root, git=False, files=False)
    _helper(clone, image, workspace.EXPORT, say, quiet)
    bundle = workspace.outbound_bundle(clone)
    if bundle is None:  # the helper said why
        if prune:
            for name in workspace.drop_fetched(clone):
                say(f"{clone.label}- [deleted] {approval.shown(name)}")
        return False
    try:
        with progress.step(f"{clone.label}fetching the sandbox's branches"):
            told = workspace.fetch(clone, bundle, prune)
    finally:
        shutil.rmtree(clone.transfer / "out", ignore_errors=True)
    for line in told.splitlines():
        if not line.startswith("From "):
            say(clone.label + approval.shown(line.strip()))
    return True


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
    agbox/<branch> here (Clone.namespace in an added project's), so it is
    there once you are back at your prompt. A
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
    """`agbox sync [git|files]`: your commits, sandbox.copy, or both, into
    each clone now. A running sandbox keeps its checkouts: your newer commits
    wait at host/<branch> for the agent."""
    image = _ready(config, "sync")
    git, files = what in ("all", "git"), what in ("all", "files")
    clones = workspace.clones(config)
    for clone in clones:
        workspace.check_repository(clone)
    with startlock.workspace(config):
        running = _running(config)
        for clone in clones:
            if clone.name is not None and not docker.volume_exists(clone.volume):
                _tell(f"{clone.label}no clone yet: the next start makes it")
                continue
            if git:
                action = workspace.SYNC_GIT if running else workspace.START
                _git_in(clone, image, action, files=files)
            else:
                _prepare(clone, git=False, files=files)
            if files and (running or not git):
                _helper(clone, image, workspace.SYNC_FILES)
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
    clone: workspace.Clone,
    image: str,
    action: str,
    say: Say = _tell,
    quiet: bool = False,
) -> None:
    """Run the workspace helper on one clone; the caller holds the
    workspace lock."""
    transfer = clone.transfer
    script = generate.write_workspace_script(clone.sandbox)
    args = docker.helper_command(
        image,
        clone.volume,
        str(clone.root),
        [
            (str(transfer / "in"), workspace.HELPER_IN, True),
            (str(transfer / "out"), workspace.HELPER_OUT, False),
            (str(script), workspace.HELPER_SCRIPT, True),
        ],
        workspace.HELPER_SCRIPT,
        action,
    )
    with progress.step(f"workspace: {clone.label}{action}"):
        code, output = docker.run_helper(args, quiet=quiet)
    for line in workspace.report(clone):
        say(f"sandbox: {clone.label}{approval.shown(line)}")
    (transfer / "out" / workspace.REPORT_FILE).unlink(missing_ok=True)
    if code == workspace.NEEDS_EVERYTHING and action in (
        workspace.START,
        workspace.SYNC_GIT,
    ):
        raise _NeedsEverythingError()
    if code != 0:
        last = output.splitlines()[-1:] if output else []
        raise AgboxError(
            f"the sandbox's clone{f' of {clone.name}' if clone.name else ''} could "
            f"not be brought up to date ({action}, exit {code}); "
            + (approval.shown(last[0]) if last else "see above")
        )


class _NeedsEverythingError(AgboxError):
    """The clone lacks what a bundle of only the new commits builds on."""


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
