# SPDX-License-Identifier: GPL-3.0-or-later
"""Git on this machine must run nothing the agent wrote.

Git runs commands named in its config files and hooks: `core.fsmonitor` on
every `git status` (a git-aware shell prompt runs it on `cd`), filter drivers
on checkout, hooks on commit. The agent can write every git directory inside
the folder, so:

- the hooks and config of every git directory found at start (the folder's
  own, `.git/modules/**`, nested repositories) are mounted read-only;
- a git directory the agent creates during a session, or a setting in a file
  agbox does not mount (`config.worktree`), cannot be stopped that way, so the
  settings and hooks that run commands are compared with the ones you last
  approved: after each session agbox reports new ones, and the next start
  asks you first.

The approved list is kept with the approved settings, outside the folder.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Collection
from pathlib import Path

from . import hidden
from .config import Config, ConfigError, config_home, replacements

# Not searched for nested repositories: third-party code, slow to walk.
SKIP_DIRS = {"node_modules", "vendor"}
CONFIG_FILES = ("config", "config.worktree")
APPROVED_NAME = "git.json"

# Keys whose value git runs as a command (or that pull in other config).
_RUNS = re.compile(
    r"""^(
        core\.(fsmonitor|hookspath|sshcommand|pager|editor|askpass|gitproxy
               |alternaterefscommand)
      | sequence\.editor | diff\.external | uploadpack\.packobjectshook
      | gpg\.(.+\.)?program | credential\.(.+\.)?helper
      | filter\..+\.(clean|smudge|process)
      | diff\..+\.(textconv|command) | merge\..+\.driver
      | include\.path | includeif\..+\.path
      | pager\..+ | remote\..+\.(uploadpack|receivepack)
    )$""",
    re.X | re.I,
)


def hidden_folders(config: Config) -> list[Path]:
    """The folders the agent sees empty, in every folder the sandbox mounts:
    nothing in them reaches the host, so git directories there need no
    protection and are not searched."""
    # The same list generate.covered makes (a replaced folder shows its
    # stand-in, so it is searched), so one search serves both.
    found: list[Path] = []
    for folder in config.folders:
        replaced = replacements(folder)
        found += [
            d
            for d in hidden.resolve(folder.root, folder.hidden)[1]
            if d not in replaced
        ]
    return found


def sandbox_findings(config: Config, skip: Collection[Path] | None = None) -> list[str]:
    """findings() of every folder the sandbox mounts, an added project's
    lines led by its name. `skip`: hidden folders (default: hidden now)."""
    if skip is None:
        skip = hidden_folders(config)
    lines = findings(config.root, skip)
    for project in config.projects:
        lines += [f"{project.name}: {line}" for line in findings(project.root, skip)]
    return sorted(lines)


def git_dirs(root: Path, skip: Collection[Path] = ()) -> list[Path]:
    """Every git directory inside the folder: its own, nested repositories'
    and their submodules' (`modules/**`). A git directory outside the folder
    is left alone: the agent cannot reach it. Found once per start (walking a
    big folder takes seconds)."""
    return list(
        hidden.remembered(
            ("git_dirs", root, frozenset(skip)), lambda: _git_dirs(root, skip)
        )
    )


def _git_dirs(root: Path, skip: Collection[Path]) -> list[Path]:
    found: set[Path] = set()
    unseen = {str(path) for path in skip}
    for dirpath, dirnames, filenames in os.walk(root):
        if ".git" in dirnames or ".git" in filenames:
            gitdir = _gitdir_of(Path(dirpath), root)
            if gitdir is not None:
                found.add(gitdir)
        dirnames[:] = [
            d
            for d in dirnames
            if d != ".git"
            and d not in SKIP_DIRS
            and not (unseen and f"{dirpath}{os.sep}{d}" in unseen)
        ]
    for gitdir in sorted(found):
        modules = gitdir / "modules"
        if modules.is_dir() and not modules.is_symlink():
            for dirpath, _, filenames in os.walk(modules):
                if "HEAD" in filenames and "config" in filenames:
                    found.add(Path(dirpath))
    for gitdir in sorted(found):
        worktrees = gitdir / "worktrees"
        if worktrees.is_dir() and not worktrees.is_symlink():
            found.update(d for d in worktrees.iterdir() if _real_dir(d))
    for gitdir in sorted(found):
        common = _common_dir(gitdir)
        if (
            common is not None
            and root in common.parents
            and _real_dir(common)
            and common.resolve() == root.resolve() / common.relative_to(root)
        ):
            found.add(common)
    return sorted(found)


def protected(root: Path, skip: Collection[Path] = ()) -> list[Path]:
    """The hooks folders and config files to mount read-only: every git
    directory's `hooks` and `config`. The folder's own `hooks` is created when
    missing, else the agent could create it."""
    own = _gitdir_of(root, root)
    paths: list[Path] = []
    for gitdir in git_dirs(root, skip):
        hooks = gitdir / "hooks"
        if hooks.is_symlink():
            raise ConfigError(_link_refused(hooks))
        if gitdir == own:
            hooks.mkdir(exist_ok=True)
        if hooks.is_dir():
            paths.append(hooks)
        config = gitdir / "config"
        if config.is_symlink():
            raise ConfigError(_link_refused(config))
        if config.is_file():
            paths.append(config)
    return paths


def findings(root: Path, skip: Collection[Path] = ()) -> list[str]:
    """What git would run, per git directory: settings that run commands and
    hook files, one line each, sorted."""
    lines: list[str] = []
    own = _gitdir_of(root, root)
    for gitdir in git_dirs(root, skip):
        where = gitdir.relative_to(root).as_posix()
        for name in CONFIG_FILES:
            path = gitdir / name
            if path.is_file() and not path.is_symlink():
                lines += [f"{where}/{name}: {e}" for e in _running_settings(path)]
        if _plain_worktree(gitdir, own):
            pass  # git's own layout: config and hooks are the folder's own
        elif (gitdir / "commondir").exists() or (gitdir / "commondir").is_symlink():
            # Git reads config and hooks from the directory this names.
            common = _common_dir(gitdir)
            target = _printable(str(common)) if common else "(unreadable)"
            lines.append(f"{where}/commondir: {target}")
        hooks = gitdir / "hooks"
        if hooks.is_dir() and not hooks.is_symlink():
            for hook in sorted(hooks.iterdir()):
                if hook.name.endswith(".sample") or not hook.is_file():
                    continue
                digest = hashlib.sha256(hook.read_bytes()).hexdigest()[:16]
                lines.append(f"{where}/hooks/{_printable(hook.name)}: {digest}")
    return sorted(lines)


def check(config: Config, store: Path, interactive: bool | None = None) -> None:
    """Before a start: ask about settings that run commands and hooks that
    appeared since you last approved; refuse when you don't approve."""
    from .approval import confirm

    current = sandbox_findings(config)
    approved = _load(store)
    if approved is None:  # first start with this check: what is there is yours
        save(store, current)
        return
    new = [line for line in current if line not in approved]
    if new:
        print(
            "agbox: git in this folder would now run commands on this machine "
            "that you have not approved (written by the agent, or by you since):",
            file=sys.stderr,
        )
        sys.stderr.writelines(f"  {line}\n" for line in new)
        confirm(interactive)
    if current != approved:
        save(store, current)


def unapproved(
    config: Config, store: Path, skip: Collection[Path] | None = None
) -> list[str]:
    """What git would run now that you have not approved. `skip`: the folders
    that were hidden during the session (default: the ones hidden now)."""
    approved = _load(store) or []
    return [line for line in sandbox_findings(config, skip) if line not in approved]


def report(config: Config, store: Path, skip: Collection[Path] | None = None) -> None:
    """After a session: say loudly what it added that git would run. `skip`:
    the folders hidden during it, known from the start, so nothing walks for
    them again (a new folder the agent made is not among them: it is searched)."""
    new = unapproved(config, store, skip)
    if not new:
        return
    print(
        "agbox: warning: after this session, git in this folder would run "
        "commands on this machine that you have not approved; check them "
        "before running git here (a git-aware prompt runs git on `cd`):",
        file=sys.stderr,
    )
    sys.stderr.writelines(f"  {line}\n" for line in new)
    print("agbox: the next start asks before going on.", file=sys.stderr)


def save(store: Path, lines: list[str]) -> None:
    store.mkdir(parents=True, exist_ok=True)
    (store / APPROVED_NAME).write_text(json.dumps(lines, indent=1), encoding="utf-8")


def _load(store: Path) -> list[str] | None:
    path = store / APPROVED_NAME
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return []
    return [str(line) for line in data] if isinstance(data, list) else []


def _running_settings(path: Path) -> list[str]:
    """`key=value` of each setting in `path` that runs a command, read by git
    itself without following includes (include.path is reported instead)."""
    result = subprocess.run(
        ["git", "config", "--file", str(path), "--no-includes", "--null", "--list"],
        capture_output=True,
        cwd=_neutral_dir(),
        env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"},
    )
    if result.returncode != 0:
        return ["(git cannot read this file: check it by hand)"]
    entries = []
    for entry in result.stdout.decode("utf-8", "replace").split("\0"):
        key, _, value = entry.partition("\n")
        if not key:
            continue
        alias = key.lower().startswith("alias.") and value.lstrip().startswith("!")
        if alias or _RUNS.match(key):
            entries.append(f"{_printable(key)}={_printable(value)}")
    return entries


def _gitdir_of(base: Path, root: Path) -> Path | None:
    """The git directory of the repository at `base`, when it is inside the
    folder; refuses one reached through a link."""
    dot = base / ".git"
    if dot.is_symlink():
        raise ConfigError(_link_refused(dot))
    if dot.is_dir():
        gitdir = dot
    elif dot.is_file():  # a worktree or submodule: "gitdir: <path>"
        text = dot.read_text(encoding="utf-8", errors="replace").strip()
        if not text.startswith("gitdir:"):
            return None
        gitdir = Path(os.path.normpath(base / text[len("gitdir:") :].strip()))
        if root not in gitdir.parents:
            return None  # outside the folder: not mounted at all
        if not gitdir.is_dir():
            return None
    else:
        return None
    if gitdir.resolve() != root.resolve() / gitdir.relative_to(root):
        raise ConfigError(_link_refused(gitdir))
    return gitdir


def _common_dir(gitdir: Path) -> Path | None:
    """The directory `gitdir/commondir` sends git to for config and hooks
    (set in a linked worktree's git directory; the agent can write one into
    any git directory), or None."""
    path = gitdir / "commondir"
    if path.is_symlink() or not path.is_file():
        return None
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    return Path(os.path.normpath(gitdir / text)) if text else None


def _plain_worktree(gitdir: Path, own: Path | None) -> bool:
    """Whether `gitdir` is a linked worktree's git directory as `git worktree
    add` makes it: `<own>/worktrees/<name>`, with a commondir naming the
    folder's own git directory, whose config and hooks are already mounted
    read-only and listed themselves. Such a commondir adds nothing to ask
    about; one naming anywhere else is still reported."""
    if own is None or gitdir.parent != own / "worktrees":
        return False
    common = _common_dir(gitdir)
    return (
        common is not None
        and _real_dir(common)
        and _real_dir(own)
        and common.resolve() == own.resolve()
    )


def _real_dir(path: Path) -> bool:
    return path.is_dir() and not path.is_symlink()


def _neutral_dir() -> Path:
    home = config_home()
    home.mkdir(parents=True, exist_ok=True)
    return home


def _printable(text: str) -> str:
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def _link_refused(path: Path) -> str:
    return (
        f"{path} is a symbolic link, or inside one; agbox mounts it read-only and "
        "does not follow links the agent could have made. Replace it with the real "
        "folder or file (e.g. `mv .git-real .git`), then start again"
    )
