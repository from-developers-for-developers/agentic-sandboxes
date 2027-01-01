# SPDX-License-Identifier: GPL-3.0-or-later
"""The sandbox's workspace from the command line: the clone made or brought up
to date before a start, `agbox push` and `agbox pull` (see workspace.py)."""

from __future__ import annotations

import contextlib
import shutil
import subprocess
import sys
import tempfile
import termios
from collections.abc import Callable, Iterable
from pathlib import Path

from .. import (
    approval,
    copied,
    docker,
    generate,
    personal,
    progress,
    shared,
    startlock,
    tui,
    workspace,
)
from .. import config as cfg
from ..agents import Agent
from ..errors import AgboxError

# Where agbox was started (`-C DIR` or the current folder): the branch checked
# out there is the one the sandbox follows. Set by cli.main.
started_in: Path | None = None

# How you ran agbox here, for the commands messages name: `agbox my` in your
# personal sandbox. Set by cli.main.
agbox = "agbox"

# Where a line for you goes: the terminal, or a list (agbox-fetch's answer).
Say = Callable[[str], None]


def _tell(line: str) -> None:
    print(f"agbox: {line}", file=sys.stderr)


def fill(config: cfg.Config, agent: Agent) -> None:
    """Before a start: make each clone, or bring your commits, sandbox.copy
    and the shared folder in. A sandbox of the folder already running keeps its
    checkouts."""
    clones = workspace.clones(config)
    workspace.check_repositories(config)
    workspace.make_folders(config)
    image = generate.image_name(config, agent)
    with startlock.workspace(config):
        busy = running(config)
        for clone in clones:
            shared.make(clone)
            exists = docker.volume_exists(clone.volume)
            leave, there = _agents_files(clone, image, exists)
            if busy and exists:
                inbound = _git_in(clone, image, workspace.SYNC_GIT, leave)
                _helper(clone, image, workspace.SYNC_FILES)
            else:
                # A project added since the sandbox started gets its clone
                # now; the running session sees it at its next start.
                inbound = _git_in(clone, image, workspace.START, leave)
            _copy_under_ww(clone, image, inbound)
            copied.remember_sent(clone, inbound.copied)
            _send_shared(clone, image, there)
            for line in inbound.skipped:
                print(
                    f"agbox: warning: {clone.label}remote {approval.shown(line)}",
                    file=sys.stderr,
                )
    _hint_ww(config)


def _outside_git(clone: workspace.Clone) -> str:
    """What crosses beside commits, for a line to you."""
    folder = clone.folder
    copies = any(entry != folder.shared for entry in folder.copy)
    return f"sandbox.copy or {folder.shared}" if copies else folder.shared


def _changes(
    clone: workspace.Clone,
    image: str,
    say: Say = _tell,
    quiet: bool = False,
    only_shared: bool = False,
) -> copied.Changes:
    """What the agent changed in sandbox.copy's entries and the shared folder.
    With `sandbox.shared: live`, the shared folder's files are stored here
    and only what is left of them returned. The caller holds the workspace
    lock."""
    entries = [clone.folder.shared] if only_shared else None
    limit = shared.MAX_LIVE_BYTES if only_shared else copied.MAX_ARCHIVE_BYTES
    copied.prepare(clone, entries, limit)
    _helper(clone, image, workspace.EXPORT_FILES, say, quiet)
    changes = copied.read(clone, entries, limit)
    if clone.sandbox.live:
        for line in shared.take_in(changes):
            say(f"{clone.label}{approval.shown(line)}")
    return changes


def _agents_files(
    clone: workspace.Clone, image: str, exists: bool = True, force: bool = False
) -> tuple[list[str], copied.Changes | None]:
    """Before yours go in: the sandbox.copy entries to leave as they are in
    the clone (copying them in again would lose what the agent changed
    there), and what the clone has; None when the shared folder is to be left
    alone. exists: a new clone has nothing yet."""
    if not exists:
        copied.remember(clone, {clone.folder.shared: {}})
        return [], copied.Changes(clone)
    copies = [e for e in clone.folder.copy if e != clone.folder.shared]
    if not copies and shared.unused(clone):
        return [], None
    try:
        changes = _changes(clone, image)
    except (AgboxError, OSError) as error:
        _tell(
            f"warning: {clone.label}{_outside_git(clone)} was not copied in: what the "
            f"agent changed there can't be told ({approval.shown(str(error))})"
            + (f"; `{agbox} push --force` replaces sandbox.copy" if copies else "")
        )
        return [] if force else copies, None
    finally:
        shutil.rmtree(clone.transfer / "out", ignore_errors=True)
    if force:
        return [], changes
    for entry in changes.changed_entries:
        count = sum(c.kind != copied.DELETED for c in changes.by_entry[entry])
        _tell(
            f"{clone.label}{approval.shown(entry)} was not copied in: the agent "
            f"changed {count} file(s) there. `{agbox} pull` shows them and asks "
            f"whether to store them here; `{agbox} push --force` replaces them "
            "with yours"
        )
    return changes.changed_entries, changes


def _send_shared(
    clone: workspace.Clone,
    image: str,
    there: copied.Changes | None,
    again: bool = True,
    force: bool = False,
    say: Say = _tell,
    quiet: bool = False,
) -> bool:
    """Your files of the shared folder into the clone, one by one; whether
    none was held back. `there`: what the clone has (None: leave it alone).
    The caller holds the workspace lock."""
    if there is None:
        return True
    going = shared.outgoing(there, again, force)
    if going.send or going.remove:
        sending = shared.prepare(clone, going)
        _helper(clone, image, workspace.MERGE_FILES, say, quiet)
        shared.remember(clone, going, sending)
    else:
        copied.remember(clone, {clone.folder.shared: going.agreed})
    for rel in going.both:
        say(
            f"{clone.label}{approval.shown(rel)} was not copied in: the agent changed "
            f"it too. `{agbox} pull` stores its version next to yours; "
            f"`{agbox} push --force` replaces it"
        )
    return not going.both


def exchange_for_session(config: cfg.Config, agent: Agent) -> list[str]:
    """The shared folder's files, both ways, while the session runs
    (livefiles.py): nothing on the terminal it holds; the lines are for you
    once it is over."""
    image = _ready(config, agent)
    lines: list[str] = []
    with progress.silenced(), startlock.workspace(config):
        for clone in workspace.clones(config):
            if not docker.volume_exists(clone.volume):
                continue
            try:
                there = _changes(clone, image, lines.append, True, only_shared=True)
            finally:
                shutil.rmtree(clone.transfer / "out", ignore_errors=True)
            _send_shared(clone, image, there, again=False, say=lines.append, quiet=True)
    return lines


def _prepare(
    clone: workspace.Clone, leave: Iterable[str], files: bool
) -> workspace.Inbound:
    with progress.step(f"workspace: {clone.label}preparing what goes in"):
        return workspace.prepare_inbound(
            clone, _start(clone), git=True, files=files, leave=leave
        )


def _git_in(
    clone: workspace.Clone,
    image: str,
    action: str,
    leave: Iterable[str] = (),
    files: bool = True,
    say: Say = _tell,
    quiet: bool = False,
) -> workspace.Inbound:
    """Your commits into the clone with `action` (START or SYNC_GIT): only
    those it doesn't have yet, or all of them when it lost what those build
    on. The caller holds the workspace lock."""
    inbound = _prepare(clone, leave, files)
    try:
        _helper(clone, image, action, say, quiet)
    except _NeedsEverythingError:
        workspace.forget_sent(clone)
        inbound = _prepare(clone, leave, files)
        _helper(clone, image, action, say, quiet)
    workspace.remember_sent(clone, inbound)
    for line in inbound.left_out:
        say(f"{clone.label}{line}")
    return inbound


def _copy_under_ww(
    clone: workspace.Clone, image: str, inbound: workspace.Inbound
) -> None:
    """The sandbox.copy entries under .ww, by a helper of their own: it has
    the sandbox's ww state mounted there, which git's work must not touch."""
    if set(inbound.copied) & set(workspace.ww_copies(clone)):
        _helper(clone, image, workspace.SYNC_WW)


def _start(clone: workspace.Clone) -> Path:
    return workspace.start_of(clone, started_in)


def fetch(
    config: cfg.Config,
    prune: bool,
    hint: bool = True,
    say: Say = _tell,
    quiet: bool = False,
    agent: Agent | None = None,
) -> int:
    """The first half of `agbox pull`: the agent's branches as
    agbox/<branch> here (in an added project's repository, under
    Clone.namespace). quiet: the
    helper's output is not shown, only told through `say` when it fails;
    agent: whose image the helper runs in (None: the folder's default)."""
    image = _ready(config, agent)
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


def send_for_session(
    config: cfg.Config, agent: Agent, clones: Iterable[workspace.Clone]
) -> None:
    """Your new commits into these clones while the session runs
    (hostwatch.py): nothing on the terminal it holds, nothing of
    sandbox.copy, and the agent's checkout left alone."""
    image = _ready(config, agent)
    with progress.silenced(), startlock.workspace(config):
        for clone in clones:
            if docker.volume_exists(clone.volume):
                _git_in(
                    clone,
                    image,
                    workspace.SYNC_GIT,
                    files=False,
                    say=lambda line: None,
                    quiet=True,
                )


def after_session(config: cfg.Config) -> None:
    """When a session ends: what the agent committed, fetched as
    agbox/<branch> here (Clone.namespace in an added project's), so it is
    there once you are back at your prompt. A
    failure only warns: `agbox pull` tries again, and the commits stay in the
    clone meanwhile. Files it changed outside git are only counted (with
    `sandbox.shared: live` the shared folder's are stored first); in
    your personal sandbox they are what it is for, so you are asked at once,
    as `agbox pull` asks."""
    try:
        fetch(config, prune=False, hint=False)
    except (AgboxError, OSError, subprocess.SubprocessError) as error:
        print(
            "agbox: warning: the sandbox's branches were not fetched "
            f"({approval.shown(str(error))}); `{agbox} pull` tries again",
            file=sys.stderr,
        )
    try:
        if personal.is_personal(config) and _in_terminal():
            _bring_files(config, yes=False)
        else:
            _note_changes(config)
    except (AgboxError, OSError, subprocess.SubprocessError) as error:
        _tell(
            "warning: what the agent changed outside git can't be told "
            f"({approval.shown(str(error))}); `{agbox} pull` tries again"
        )


def _note_changes(config: cfg.Config) -> None:
    """Say, without asking, that the agent changed files no commit brings."""
    image = _ready(config)
    with startlock.workspace(config):
        for clone in workspace.clones(config):
            if not docker.volume_exists(clone.volume):
                continue
            try:
                count = len(_changes(clone, image).found)
            finally:
                shutil.rmtree(clone.transfer / "out", ignore_errors=True)
            if count:
                _tell(
                    f"{clone.label}the agent changed {count} file(s) of "
                    f"{_outside_git(clone)}, which no commit brings: "
                    f"`{agbox} pull` shows them and asks whether to store them here"
                )


def pull(config: cfg.Config, prune: bool, yes: bool) -> int:
    """`agbox pull`: the agent's branches, then what it changed in
    sandbox.copy and the shared folder, for you to choose what is stored
    here."""
    fetch(config, prune)
    if not _bring_files(config, yes):
        names = dict.fromkeys(_outside_git(c) for c in workspace.clones(config))
        _tell(f"nothing new from the agent in {', '.join(names)}")
    return 0


def _bring_files(config: cfg.Config, yes: bool) -> bool:
    """Show what the agent changed outside git, for you to choose what is
    stored here; whether it changed anything."""
    clones = workspace.clones(config)
    image = _ready(config)
    with tempfile.TemporaryDirectory(prefix="agbox-pull-") as folder:
        found = []
        # Not held while you decide: a start would wait for your answer.
        with startlock.workspace(config):
            for clone in clones:
                if not docker.volume_exists(clone.volume):
                    continue
                try:
                    changes = _changes(clone, image)
                    copied.keep(changes, Path(folder))
                finally:
                    shutil.rmtree(clone.transfer / "out", ignore_errors=True)
                found.append(changes)
        for changes in found:
            _offer(changes, yes)
    return any(changes.found for changes in found)


def _in_terminal() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _offer(changes: copied.Changes, yes: bool) -> None:
    """Show the agent's changes in one clone, for you to choose what is
    stored: all but the deletions to begin with."""
    clone = changes.clone
    for line in changes.left_out:
        _tell(f"{clone.label}left in the sandbox: {approval.shown(line)}")
    if not changes.found:
        return
    # A file you changed and it deleted: yours stays, there is no question.
    asked = [c for c in changes.found if c.kind != copied.DELETED or not c.yours_too]
    options = [_option(change) for change in asked]
    checked = [change.kind != copied.DELETED for change in asked]
    _tell(f"{clone.label}the agent changed these files of {_outside_git(clone)}:")
    if yes or not _in_terminal():
        sys.stderr.writelines(f"  {option}\n" for option in options)
        if not yes:
            _tell(f"nothing stored: run `{agbox} pull` in a terminal, or with --yes")
            return
        chosen = [change for change, on in zip(asked, checked, strict=True) if on]
    else:
        ui = tui.Terminal()
        ui.write(
            f"   Checked files are stored in {clone.root}; ctrl-c: none.\n"
            "   ↑/↓ move · space toggle · enter store"
        )
        # An enter typed before the list was there doesn't answer it.
        with contextlib.suppress(termios.error, OSError, ValueError):
            termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
        try:
            picked = ui.checkbox(
                options, checked, look=lambda i: _show_difference(changes, asked[i])
            )
        except (tui.AbortedError, KeyboardInterrupt):
            _tell("nothing stored; the files stay in the sandbox")
            return
        chosen = [asked[i] for i in picked]
    for line in copied.store(changes, chosen):
        _tell(approval.shown(line))
    left = [c for c in asked if c not in chosen]
    kept = sum(c.kind == copied.DELETED for c in left)
    if kept:
        _tell(
            f"{kept} file(s) the agent deleted are kept here, and go in again with "
            f"the next start or `{agbox} push`"
        )
    if len(left) > kept:
        _tell(
            f"{len(left) - kept} file(s) stay in the sandbox only: `{agbox} pull` asks "
            f"again, `{agbox} push --force` replaces them with yours"
        )
    _tell(f"{clone.label}{len(chosen)} change(s) stored in {clone.root}")


def _option(change: copied.Change) -> str:
    """One change as the list shows it: the path first."""
    if change.kind == copied.DELETED:
        what = "deleted: checking it deletes yours"
    else:
        what = f"{change.kind}, {_size(change.size)}"
    if change.yours_too:
        what += f"; you changed it too, so it is saved as NAME{copied.BESIDE}"
    return f"{approval.shown(change.path)}  {what}"


def _show_difference(changes: copied.Changes, change: copied.Change) -> None:
    color = tui.Terminal().color
    for line in copied.difference(changes, change):
        print(f"   {tui.diff_line(approval.shown(line), color)}")
    print(flush=True)


def _size(count: int) -> str:
    kilobytes = count / 1024
    return f"{kilobytes:,.0f} KB" if kilobytes >= 1 else f"{count} B"


def push(config: cfg.Config, force: bool = False) -> int:
    """`agbox push`: your commits, sandbox.copy and the shared folder into each
    clone now. An entry of sandbox.copy the agent changed, and a file of the
    shared folder you both changed, is left alone (force: replaced).
    A running sandbox keeps its checkouts: your newer commits wait at
    host/<branch> for the agent."""
    image = _ready(config)
    clones = workspace.clones(config)
    workspace.check_repositories(config)
    refused = False
    with startlock.workspace(config):
        busy = running(config)
        for clone in clones:
            if clone.name is not None and not docker.volume_exists(clone.volume):
                _tell(f"{clone.label}no clone yet: the next start makes it")
                continue
            shared.make(clone)
            leave, there = _agents_files(clone, image, force=force)
            refused = refused or bool(leave)
            action = workspace.SYNC_GIT if busy else workspace.START
            inbound = _git_in(clone, image, action, leave)
            if busy:
                _helper(clone, image, workspace.SYNC_FILES)
            _copy_under_ww(clone, image, inbound)
            copied.remember_sent(clone, inbound.copied)
            sent = _send_shared(clone, image, there, force=force)
            refused = refused or not sent
    return 1 if refused else 0


def _ready(config: cfg.Config, agent: Agent | None = None) -> str:
    """The image the helper runs in, for `agbox pull` or `agbox push` on a
    clone that exists."""
    docker.require_docker()
    from .sandbox import agent_for  # sandbox imports this module

    image = generate.image_name(config, agent or agent_for(config, None))
    # The first clone: the main folder's, or a folder of repositories' first
    # project's.
    first = workspace.clones(config)[0]
    if not docker.image_exists(image) or not docker.volume_exists(first.volume):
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
    mounts = [
        (str(transfer / "in"), workspace.HELPER_IN, True),
        (str(transfer / "out"), workspace.HELPER_OUT, False),
        (str(script), workspace.HELPER_SCRIPT, True),
    ]
    # As the sandbox has it, where files under .ww cross.
    if action in (workspace.SYNC_WW, workspace.EXPORT_FILES) and workspace.ww_copies(
        clone
    ):
        workspace.make_folders(clone.sandbox)
        store = str(workspace.ww_store(clone.sandbox))
        mounts.append((store, str(clone.root / workspace.WW_DIR), False))
    args = docker.helper_command(
        image,
        clone.volume,
        str(clone.root),
        mounts,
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


def running(config: cfg.Config) -> bool:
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
