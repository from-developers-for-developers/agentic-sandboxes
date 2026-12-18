# SPDX-License-Identifier: GPL-3.0-or-later
"""Projects added to the main project's sandbox (`sandbox.projects`).

Each is mounted at its own path and gets what the main folder gets, worked
out from its own folder: its git directories' hooks and config read-only and
what git there runs approved, its hidden and replaced paths, its settings
files read-only, the credentials `git.access` gives its remotes (pinned when
you approve), and the services of its compose stack you name. Its settings
come with the main project's approval: a change to them asks again.
"""

from __future__ import annotations

import dataclasses

from . import gitrepos
from .config import Config
from .gitrepos import Remote


def remotes(config: Config) -> list[Remote]:
    """The remotes of every folder the sandbox mounts, read once for a start:
    the main project's as they are, an added project's as NAME:REMOTE (how
    its `git.access` names them, see config._merge_project)."""
    found = gitrepos.read(config.root)
    for project in config.projects:
        found += [
            dataclasses.replace(remote, name=f"{project.name}:{remote.name}")
            for remote in gitrepos.read(project.root)
        ]
    return found


def unreadable(config: Config) -> list[str]:
    """Why a folder's git config couldn't be read for its remotes, each."""
    found = []
    for folder in config.folders:
        problem = gitrepos.unreadable(folder.root)
        if problem:
            found.append(problem)
    return found


def environment(config: Config) -> str:
    """AGBOX_PROJECTS for the sandbox: `NAME=PATH` per added project, one a
    line, for its skills and scripts."""
    return "".join(f"{p.name}={p.root}\n" for p in config.projects)
