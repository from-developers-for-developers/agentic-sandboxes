# SPDX-License-Identifier: GPL-3.0-or-later
"""Settings the sandbox starts with must be ones you approved.

agbox.yaml and agbox.local.yaml live in the folder the agent can write to.
Without this check an agent could weaken its next sandbox (stop hiding .env),
mount a folder of this machine (sandbox.mounts, sandbox.folders), or have
`host_values` run commands on this machine. The approved copies live outside
the folder, in the user's config directory, where the sandbox cannot reach
them.

What is compared and stored is the text the settings were loaded from
(Config.texts), never a second read of the files: an agent changing them in
between cannot get unapproved settings used.
"""

from __future__ import annotations

import hashlib
import shutil
import sys
import unicodedata
from pathlib import Path
from typing import TYPE_CHECKING

from .config import (
    CONFIG_NAME,
    OVERRIDE_NAME,
    Config,
    ConfigError,
    config_home,
)

if TYPE_CHECKING:
    from . import review
    from .gitrepos import Remote

FILES = (CONFIG_NAME, OVERRIDE_NAME)
# Where added projects' approved settings are kept, in the store.
PROJECTS_DIR = "projects"
NOT_REVIEWED = "not started; review the settings, then run `agbox approve`"
NOT_APPROVED = "not started; the settings were not approved"


def store(config: Config) -> Path:
    key = hashlib.sha256(str(config.config_dir).encode()).hexdigest()[:16]
    return config_home() / "approved" / key


def approved_settings(config: Config) -> str | None:
    """The approved text of agbox.yaml; None before the first approval."""
    return approved_text(config, CONFIG_NAME)


def check(
    config: Config,
    interactive: bool | None = None,
    remotes: list[Remote] | None = None,
) -> None:
    """Return if the settings, and the remotes `git.access` gives a
    credential, are approved; ask about changes; raise if refused. `remotes`:
    the folder's, as read once for this start (read here without)."""
    pins = remotes_text(config, remotes)
    changes = pin_changes(config, pins)
    if _settings_approved(config):
        if not changes:
            if _read_pins(config) is None:
                _save_pins(config, pins)  # nothing to approve: no credential given
            return
        print(
            "agbox: the remotes git.access gives a credential changed since you "
            "approved them:",
            file=sys.stderr,
        )
        confirm_each(interactive, _remotes_change(changes), "give them the credentials")
        _save_pins(config, pins)
        return
    _check_settings(config, interactive, changes)
    _save_pins(config, pins)


def _settings_approved(config: Config) -> bool:
    folder = store(config)
    current = _current(config)
    return folder.exists() and current == _read(folder, list(current))


def _label(config: Config, name: str) -> str:
    """How a settings file of `_current` is shown: by its name, an added
    project's by its path."""
    project, _, file = name.removeprefix(PROJECTS_DIR + "/").partition("/")
    if not file:
        return config.file_name(name)
    for added in config.projects:
        if added.name == project:
            return str(added.config.config_dir / added.config.file_name(file))
    return name


def _check_settings(
    config: Config, interactive: bool | None, changes: list[str]
) -> None:
    from . import review

    folder = store(config)
    current = _current(config)
    if not folder.exists():
        # Settings that came with the folder (e.g. a cloned repository) were
        # written by someone else, and host_values run on this machine.
        print(
            "agbox: first start in this folder; it comes with these sandbox settings:",
            file=sys.stderr,
        )
        for name, text in current.items():
            if text is not None:
                # Whole: a line starting with "#" may be content (inside a
                # block scalar), not a comment.
                sys.stderr.write(
                    f"--- {_label(config, name)}\n"
                    + "".join(f"  {shown(line)}\n" for line in text.splitlines())
                )
        _show_changes(changes)
        _show_folders(config)
        confirm(interactive)
        approve(config, pins=False)
        return
    approved = _read(folder, list(current))
    found = [
        change
        for name in current
        if current[name] != approved[name]
        for change in review.of_texts(
            "The sandbox settings changed",
            _label(config, name),
            approved[name],
            current[name],
        )
    ]
    print(
        "agbox: the sandbox settings changed since you last approved them:",
        file=sys.stderr,
    )
    _show_folders(config)
    confirm_each(interactive, [*found, *_remotes_change(changes)])
    approve(config, pins=False)


def _show_folders(config: Config) -> None:
    """What sandbox.folders lets the agent read of the folder as it is here."""
    for entry in config.extra_folders:
        if entry.source is not None:
            print(
                f"agbox: the agent can read everything in {shown(entry.source)} as "
                f"it is here, files git ignores included ({shown(entry.at)}, "
                "sandbox.folders)",
                file=sys.stderr,
            )


def shown(line: str) -> str:
    """`line` as it may be shown in a terminal: control characters (escape
    sequences could erase or redraw what the text says) as visible codes."""
    return "".join(
        c
        if c == "\t" or unicodedata.category(c)[0] != "C"
        else c.encode("unicode_escape").decode("ascii")
        for c in line
    )


def confirm(interactive: bool | None, question: str | None = None) -> None:
    if interactive is None:
        interactive = sys.stdin.isatty()
    if not interactive:
        raise ConfigError(NOT_REVIEWED)
    question = question or "start with these settings?"
    try:
        answer = input(f"agbox: {question} [y/N] ").strip().lower()
    except EOFError:  # Ctrl-D: no
        print(file=sys.stderr)
        answer = ""
    if answer not in ("y", "yes"):
        raise ConfigError(NOT_APPROVED)


def confirm_each(
    interactive: bool | None,
    changes: list[review.Change],
    then: str = "start with these settings",
) -> None:
    """`confirm`, for changes you go through one at a time."""
    from . import review

    if interactive is None:
        interactive = sys.stdin.isatty()
    if not interactive:
        review.show(changes)
        raise ConfigError(NOT_REVIEWED)
    if not review.agreed(changes, then):
        raise ConfigError(NOT_APPROVED)


def approve(
    config: Config,
    pins: bool = True,
    remotes: list[Remote] | None = None,
) -> None:
    """Store the settings as they were loaded into `config` as approved and,
    with `pins`, the remotes git.access gives a credential, as they are now
    (`remotes`, read here without)."""
    folder = store(config)
    if pins:
        _save_pins(config, remotes_text(config, remotes))
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "path").write_text(str(config.config_dir) + "\n", encoding="utf-8")
    # Projects no longer added leave nothing approved behind.
    shutil.rmtree(folder / PROJECTS_DIR, ignore_errors=True)
    for name, text in _current(config).items():
        target = folder / name
        if text is None:
            target.unlink(missing_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")


def approve_written(config: Config, written: str, name: str = CONFIG_NAME) -> bool:
    """`agbox init`: approve exactly the text it wrote to `name` (agbox.yaml,
    or agbox.local.yaml), `written`, and only while the file still holds it
    (changed since, by anyone: nothing is approved, and the next start shows
    it and asks). The caller approves only what it wrote from what is
    approved or chosen by you: a kept part (agbox.local.yaml's MCP servers,
    say) that wasn't approved is shown and asked about at the next start.
    Never the remotes (the next start shows those that get a credential).
    Returns whether it approved."""
    path = config.config_dir / config.file_name(name)
    try:
        on_disk = path.read_text(encoding="utf-8") if not path.is_symlink() else None
    except OSError:
        on_disk = None
    if on_disk != written:
        return False
    folder = store(config)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "path").write_text(str(config.config_dir) + "\n", encoding="utf-8")
    (folder / name).write_text(written, encoding="utf-8")
    return True


def approve_gone(config: Config, name: str) -> None:
    """Approve that the settings file `name` is not there (again)."""
    if not (config.config_dir / config.file_name(name)).exists():
        (store(config) / name).unlink(missing_ok=True)


def approved_text(config: Config, name: str) -> str | None:
    """The approved text of one settings file; None if there is none."""
    path = store(config) / name
    return path.read_text(encoding="utf-8") if path.is_file() else None


def is_approved(config: Config) -> bool:
    """Whether the settings as loaded are the approved ones, every file."""
    return _settings_approved(config)


def _current(config: Config) -> dict[str, str | None]:
    """The settings as loaded (a Config built by hand has no texts: read
    them), and each added project's own, as `projects/NAME/FILE`: they
    decide what the sandbox gives that project, so they are approved too."""
    if config.texts:
        current = {name: config.texts.get(name) for name in FILES}
    else:
        current = {
            name: _read_file(config.config_dir / config.file_name(name))
            for name in FILES
        }
    for project in config.projects:
        for name in FILES:
            current[f"{PROJECTS_DIR}/{project.name}/{name}"] = project.config.texts.get(
                name
            )
    return current


def _read_file(path: Path) -> str | None:
    return path.read_text(encoding="utf-8") if path.is_file() else None


def _read(folder: Path, names: list[str]) -> dict[str, str | None]:
    return {name: _read_file(folder / name) for name in names}


# ---- the remotes git.access gives a credential
#
# `git.access` gives a credential to a remote by its name; the URLs are in
# the folder's git config, and an agent that moved .git aside and wrote its
# own could point them elsewhere. So every remote that gets a credential is
# kept, with its URL, when you approve the settings ("pinned"), and any new
# or changed one is shown and asked about before a start.


def _pins_store(config: Config) -> Path:
    key = hashlib.sha256(str(config.root).encode()).hexdigest()[:16]
    return config_home() / "approved-remotes" / key


def remotes_text(config: Config, remotes: list[Remote] | None = None) -> str:
    """Each remote that gets a credential: "name<TAB>url<TAB>auth<TAB>where"
    lines, `where` the repository it reaches (host/path, an alias resolved)."""
    from . import access

    if not config.git_access:
        return ""
    if remotes is None:
        from . import projects

        remotes = projects.remotes(config)
    lines = []
    for remote in remotes:
        if remote.secret:
            continue  # gets nothing (access.plan), and its URL is never kept
        name = access.credential(remote, config.git_access)
        if name is not None:
            line = f"{remote.name}\t{remote.url}\t{name}\t{remote.shown}"
            if line not in lines:
                lines.append(line)
    return "".join(line + "\n" for line in sorted(lines))


def _parse_pins(text: str) -> tuple[set[tuple[str, str, str]], dict[str, str]]:
    """The (name, url, auth) pins, and where each URL goes (host/path)."""
    found = set()
    where: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) in (3, 4):  # noqa: PLR2004
            found.add((parts[0], parts[1], parts[2]))
            where[parts[1]] = parts[3] if len(parts) == 4 else _where(parts[1])  # noqa: PLR2004
    return found, where


def _read_pins(config: Config) -> str | None:
    path = _pins_store(config)
    return path.read_text(encoding="utf-8") if path.is_file() else None


def _save_pins(config: Config, text: str) -> None:
    path = _pins_store(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def pins(config: Config) -> str | None:
    """The approved remotes' text as it is now, for `restore_pins`."""
    return _read_pins(config)


def restore_pins(config: Config, text: str | None) -> None:
    if text is None:
        forget_remotes(config)
    else:
        _save_pins(config, text)


def approve_remotes(config: Config, shown: set[tuple[str, str, str]]) -> None:
    """Approve that these remotes, (name, URL, auth), get their credential:
    exactly those you were shown with their address and agreed to. With any
    other new or changed one, none is: the next start asks about them."""
    now = remotes_text(config)
    before, _ = _parse_pins(_read_pins(config) or "")
    after, _ = _parse_pins(now)
    if shown and after - before == shown and not before - after:
        _save_pins(config, now)


def pin_changes(config: Config, now: str) -> list[str]:
    """What changed since the remotes were last approved, in words: "remote
    origin: OLD → NEW, gets work"; for a credential of your global settings,
    the first time it goes to a host from this folder. Empty when nothing."""
    from .config import GLOBAL_SCOPE

    before, where_before = _parse_pins(_read_pins(config) or "")
    after, where = _parse_pins(now)
    where = {**where_before, **where}

    def shown_url(url: str) -> str:
        # Where it goes first: `https://github.com@evil.example/…` reads as
        # GitHub, and goes to evil.example.
        place = where.get(url) or _where(url)
        return place if place == url else f"{place} ({url})"

    lines: list[str] = []
    for name in sorted({n for n, _, _ in before | after}):
        gone = sorted((u, a) for n, u, a in before - after if n == name)
        for url, auth in sorted((u, a) for n, u, a in after - before if n == name):
            if gone:
                old, _ = gone.pop(0)
                lines.append(
                    f"remote {name}: {shown_url(old)} → {shown_url(url)}, gets {auth}"
                )
            else:
                lines.append(f"remote {name}: {shown_url(url)} gets {auth} (new)")
            entry = config.auth.get(auth)
            host = _host(where.get(url) or _where(url))
            known = {
                _host(where.get(u) or _where(u)) for _, u, a in before if a == auth
            }
            if entry is not None and entry.scope == GLOBAL_SCOPE and host not in known:
                lines.append(
                    f"  `{auth}` is from your global settings: its credential goes "
                    f"to {host} for the first time from this folder"
                )
        for url, auth in gone:
            lines.append(f"remote {name}: {shown_url(url)} no longer gets {auth}")
    return lines


def _where(url: str) -> str:
    """host/path of a URL, read as written (no alias resolved)."""
    from . import gitrepos

    repo = gitrepos.parse(url)
    return f"{repo.host}/{repo.path}" if repo else url


def _host(where: str) -> str:
    return where.partition("/")[0]


def _remotes_change(changes: list[str]) -> list[review.Change]:
    """`pin_changes`' lines as one change to go through; none for none."""
    from . import review

    if not changes:
        return []
    return [
        review.Change(
            "Remotes that get a git credential changed",
            "git.access, and the folder's git remotes",
            tuple((review.NEW, line) for line in changes),
            careful=("the agent can fetch from and push to them with it",),
        )
    ]


def _show_changes(changes: list[str]) -> None:
    if changes:
        sys.stderr.write(
            "--- remotes that get a credential\n"
            + "".join(f"  {shown(line)}\n" for line in changes)
        )


def forget_remotes(config: Config) -> None:
    """Drop the folder's approved remote URLs (`agbox reset --all`)."""
    _pins_store(config).unlink(missing_ok=True)
