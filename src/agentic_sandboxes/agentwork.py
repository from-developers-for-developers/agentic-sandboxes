# SPDX-License-Identifier: GPL-3.0-or-later
"""The agent's branches and commits as they are in your repository
(refs/remotes/agbox/*, see workspace.fetch), for `agbox git`: listing them,
checking one out, and taking one as your own branch.

The agent chose the branches' names, the commits' messages and the files.
What is listed is to be shown with approval.shown. An action works on the
commit that was listed, by its hash, not on what the branch has become since.
git runs none of the repository's hooks for it: with `core.hooksPath` in the
working tree (a hook manager's), checking a branch out would run the agent's.
Nothing of yours is lost: a branch of yours only moves forward, and git
refuses to write over uncommitted changes, and over files it ignores (your
`.env`), which it would replace unasked.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import workspace
from .errors import AgboxError
from .workspace import Clone

MAX_COMMITS = 500
DATE = "format-local:%Y-%m-%d %H:%M"

# How a branch of yours compares with the agent's of the same name.
NEW = "new"  # you have none
SAME = "same"
AHEAD = "ahead"  # the agent's has more commits
BEHIND = "behind"  # yours has all of the agent's, and more
DIVERGED = "diverged"


@dataclass(frozen=True)
class Branch:
    clone: Clone
    name: str
    commit: str
    date: str
    subject: str
    state: str
    ahead: int = 0  # commits yours doesn't have


@dataclass(frozen=True)
class Commit:
    clone: Clone
    commit: str
    date: str
    branch: str
    subject: str


def _git(where: Path, *args: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", "-C", str(where), "-c", "core.hooksPath=/dev/null", *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",  # a commit message may hold anything
            check=False,
        )
    except OSError as error:
        raise AgboxError(f"git is needed ({error})") from None


def _output(where: Path, *args: str) -> str:
    result = _git(where, *args)
    if result.returncode != 0:
        raise AgboxError(_said(result))
    return result.stdout


def _said(result: subprocess.CompletedProcess[str]) -> str:
    return result.stderr.strip() or f"git exited with {result.returncode}"


def _records(text: str, fields: int) -> list[list[str]]:
    """NUL-separated fields, a record a line."""
    found = [line.split("\0") for line in text.split("\n")]
    return [record for record in found if len(record) == fields]


def branches(clone: Clone) -> list[Branch]:
    """The agent's branches here, the latest first."""
    prefix = f"refs/remotes/{clone.namespace}/"
    listed = _output(
        clone.root,
        "for-each-ref",
        "--sort=-committerdate",
        "--format=%(refname)%00%(objectname)%00%(committerdate:"
        f"{DATE})%00%(contents:subject)",
        prefix,
    )
    yours = _yours(clone.root)
    found = []
    for ref, commit, date, subject in _records(listed, 4):
        name = ref.removeprefix(prefix)
        state, ahead = _compare(clone.root, yours.get(name), commit)
        found.append(Branch(clone, name, commit, date, subject, state, ahead))
    return found


def _yours(root: Path) -> dict[str, str]:
    listed = _output(
        root, "for-each-ref", "--format=%(refname)%00%(objectname)", "refs/heads/"
    )
    return {r.removeprefix("refs/heads/"): c for r, c in _records(listed, 2)}


def _compare(root: Path, yours: str | None, agents: str) -> tuple[str, int]:
    if yours is None:
        return NEW, 0
    if yours == agents:
        return SAME, 0
    counts = _output(
        root, "rev-list", "--left-right", "--count", f"{yours}...{agents}"
    ).split()
    behind, ahead = int(counts[0]), int(counts[1])
    if not ahead:
        return BEHIND, 0
    return (DIVERGED if behind else AHEAD), ahead


def commits(clone: Clone) -> list[Commit]:
    """The agent's commits none of your branches has, the latest first."""
    prefix = f"refs/remotes/{clone.namespace}/"
    listed = _output(
        clone.root,
        "log",
        "--no-show-signature",
        "--no-color",
        "--date-order",
        f"--max-count={MAX_COMMITS}",
        "--source",
        f"--date={DATE}",
        "--format=%H%x00%cd%x00%S%x00%s",
        f"--glob={prefix}*",
        "--not",
        "--branches",
        "--",
    )
    return [
        Commit(clone, commit, date, ref.removeprefix(prefix), subject)
        for commit, date, ref, subject in _records(listed, 4)
    ]


def checkout(branch: Branch, start: Path) -> str:
    """Check the agent's commit out in `start` (your folder, or a worktree of
    it), on no branch: a commit made there is on none of yours. Says what it
    did."""
    where = _where(branch, start)
    result = _git(
        where,
        "switch",
        "--quiet",
        "--no-recurse-submodules",
        "--no-overwrite-ignore",
        "--detach",
        branch.commit,
    )
    if result.returncode != 0:
        raise AgboxError(f"not checked out: {_said(result)}")
    return (
        f"checked out {_shown(branch)} at {branch.commit[:8]} in {where}; "
        "`git switch -` goes back"
    )


def take(branch: Branch) -> str:
    """Make your branch of the same name at the agent's commit, or move yours
    forward to it, in the worktree that has it checked out if one does. Never
    moves one that has commits the agent's lacks. Says what it did."""
    root, name = branch.clone.root, branch.name
    if _git(root, "check-ref-format", "--branch", name).returncode != 0:
        raise AgboxError(f"not taken: {name} is no name for a branch of yours")
    yours = _yours(root)
    ref = f"refs/heads/{name}"
    now = yours.get(name)
    if now is None:
        # A disk that ignores letter case would write it over yours.
        for other in yours:
            if other.casefold() == name.casefold():
                raise AgboxError(
                    f"not taken: you have a branch {other}, and some disks can't "
                    f"tell it from {name}"
                )
        _update(root, ref, branch.commit, "")
        return f"made your branch {name} at {branch.commit[:8]}"
    state, ahead = _compare(root, now, branch.commit)
    if state in (SAME, BEHIND):
        return f"your {name} has all of the agent's commits already"
    if state == DIVERGED:
        raise AgboxError(
            f"not taken: you and the agent both committed on {name}; on your "
            f"branch, `git merge {_shown(branch)}` brings them together"
        )
    held = _worktree(root, ref)
    if held is None:
        _update(root, ref, branch.commit, now)
    else:
        result = _git(
            held,
            "merge",
            "--quiet",
            "--ff-only",
            "--no-autostash",
            "--no-overwrite-ignore",
            branch.commit,
        )
        if result.returncode != 0:
            raise AgboxError(f"not taken: {_said(result)}")
    return f"moved your branch {name} forward {ahead} commit(s)"


def _update(root: Path, ref: str, new: str, old: str) -> None:
    """Move `ref`, only while it is still at `old` ("": not there)."""
    result = _git(root, "update-ref", "-m", "agbox git: take", ref, new, old)
    if result.returncode != 0:
        raise AgboxError(f"not taken: {_said(result)}")


def _worktree(root: Path, ref: str) -> Path | None:
    """The worktree that has your branch checked out."""
    path = _output(root, "for-each-ref", "--format=%(worktreepath)", ref)
    return Path(path.rstrip("\n")) if path.strip() else None


def _where(branch: Branch, start: Path) -> Path:
    if branch.clone.name is not None:
        return branch.clone.root
    return workspace.checkout_of(branch.clone.folder, start)


def _shown(branch: Branch) -> str:
    return f"{branch.clone.namespace}/{branch.name}"
