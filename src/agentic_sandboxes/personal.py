# SPDX-License-Identifier: GPL-3.0-or-later
"""Your personal sandbox (`agbox my`): one for no project, in ~/.agbox/my.

It is a folder like any other agbox sandboxes: a git repository with an
agbox.yaml, cloned into a volume, that the agent sees nothing beyond. agbox
makes it. Its shared folder (shared.py) is FILES: what the agent leaves there
reaches this machine once you were shown it and agreed (cli/workspace.py), or
by itself when you chose so (`sandbox.shared: live`).
"""

from __future__ import annotations

import contextlib
import getpass
import shutil
import subprocess
from pathlib import Path

from . import config as cfg
from . import rules, workspace
from .errors import AgboxError

FILES = cfg.PERSONAL_SHARED
# What the agent is told (its instruction file), once: yours to edit then.
INSTRUCTIONS = f"""\
# My sandbox

This is the user's personal sandbox, not a software project.

- `{FILES}/` is where you exchange files with them. What they put there comes
  in; put what you make for them there too. It reaches them within seconds, or
  when the session ends and they choose what to keep, as they set it up.
- git ignores `{FILES}/`: never commit it.
"""


def folder() -> Path:
    return cfg.personal_dir()


def is_personal(config: cfg.Config) -> bool:
    return config.root == folder()


def exists() -> bool:
    return cfg.settings_file(folder()) is not None


def create(
    agent: str,
    outbound: str,
    agent_settings: dict[str, dict[str, str]],
    live: bool = False,
) -> dict[str, str]:
    """The folder with its settings, instructions and rules; the settings
    files' texts by name, for the caller to approve. live: its files cross by
    themselves."""
    root = folder()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    _instruct(root, [agent])
    rules.add(root, [agent])
    written = {}
    if live:  # first: without agbox.yaml it is all asked again
        text = cfg.render_local(shared=cfg.LIVE)
        cfg.write_in_folder(root / cfg.settings_names(root)[1], text)
        written[cfg.OVERRIDE_NAME] = text
    written[cfg.CONFIG_NAME] = cfg.create(
        root,
        agent,
        outbound=outbound,
        agent_settings=agent_settings,
        # There is no project whose needs it could check.
        self_analysis=False,
    )
    return written


def complete() -> None:
    """What a start needs of the folder, made when it isn't there: FILES, and
    a repository with a commit. Again before each start: an earlier one may
    have been stopped half way."""
    root = folder()
    (root / FILES).mkdir(exist_ok=True)
    # An agent added since; settings that don't load are for the start to
    # report, or for `agbox my init` to replace.
    made: list[str] = []
    with contextlib.suppress(AgboxError):
        agents = cfg.load(root).agents
        made = _instruct(root, agents)
        if made:
            rules.add(root, agents)
    if _git(root, "rev-parse", "-q", "--verify", "HEAD^{commit}") is not None and (
        cfg.is_repository(root)
    ):
        if made:  # untracked files never enter the clone (workspace.uncommitted)
            _git(root, "add", "--", *made)
        return
    if shutil.which("git") is None:
        raise AgboxError("git is needed: install it, then try again")
    if _git(root, "init", "-q") is None:
        raise AgboxError(f"could not make {root} a git repository")
    _ignore_files(root)
    _name_the_author(root)
    config = cfg.load(root)
    workspace.first_commit(root, config.hidden, [cfg.settings_names(root)[1]])


def _instruct(root: Path, agents: list[str]) -> list[str]:
    """Write the instruction file of each agent that has none here; the
    names of those written."""
    missing = [
        name
        for name in (rules.AGENT_FILES.get(a, "AGENTS.md") for a in agents)
        if not (root / name).exists() and not (root / name).is_symlink()
    ]
    for name in missing:
        cfg.write_in_folder(root / name, INSTRUCTIONS)
    return missing


def _ignore_files(root: Path) -> None:
    path = root / ".gitignore"
    cfg.refuse_link(path)
    line = f"/{FILES}/"
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    if line not in text.splitlines():
        lead = "\n" if text and not text.endswith("\n") else ""
        cfg.write_in_folder(path, f"{lead}{line}\n", append=True)


def _name_the_author(root: Path) -> None:
    """git commits nothing without a name and an email: made up for this
    repository alone where you have set none."""
    try:
        user = getpass.getuser()
    except (KeyError, OSError):
        user = "me"
    for key, value in (("user.name", user), ("user.email", f"{user}@localhost")):
        if not _git(root, "config", key):
            _git(root, "config", "--local", key, value)


def _git(root: Path, *args: str) -> str | None:
    """git's answer; None when it fails."""
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args], capture_output=True, text=True, check=False
        )
    except OSError:
        return None
    return result.stdout.strip() if result.returncode == 0 else None
