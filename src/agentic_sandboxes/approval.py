# SPDX-License-Identifier: GPL-3.0-or-later
"""Settings the sandbox starts with must be ones you approved.

agbox.yaml and agbox.local.yaml live in the folder the agent can write to.
Without this check an agent could weaken its next sandbox (stop hiding .env),
mount anything through agbox.local.yaml, or have `host_values` run commands on
this machine. The approved copies live outside the folder, in the user's
config directory, where the sandbox cannot reach them.

What is compared and stored is the text the settings were loaded from
(Config.texts), never a second read of the files: an agent changing them in
between cannot get unapproved settings used. Compose is given the approved
copy of agbox.local.yaml (approved_override), not the folder's file.
"""

from __future__ import annotations

import difflib
import hashlib
import sys
import unicodedata
from pathlib import Path

from .config import CONFIG_NAME, OVERRIDE_NAME, Config, ConfigError, config_home

FILES = (CONFIG_NAME, OVERRIDE_NAME)


def store(config: Config) -> Path:
    key = hashlib.sha256(str(config.config_dir).encode()).hexdigest()[:16]
    return config_home() / "approved" / key


def approved_override(config: Config) -> Path | None:
    """The approved copy of agbox.local.yaml, for compose; None without one."""
    path = store(config) / OVERRIDE_NAME
    return path if path.is_file() else None


def check(config: Config, interactive: bool | None = None) -> None:
    """Return if the settings are approved; ask about changes; raise if refused."""
    folder = store(config)
    current = _current(config)
    if not folder.exists():
        # Settings that came with the folder (e.g. a cloned repository) were
        # written by someone else, and host_values run on this machine.
        print(
            "agbox: first start in this folder; it comes with these sandbox settings:",
            file=sys.stderr,
        )
        for name in FILES:
            text = current[name]
            if text is not None:
                # Whole: a line starting with "#" may be content (inside a
                # block scalar), not a comment.
                sys.stderr.write(
                    f"--- {name}\n"
                    + "".join(f"  {shown(line)}\n" for line in text.splitlines())
                )
        confirm(interactive)
        approve(config, git=False)
        return
    approved = _read(folder)
    if current == approved:
        return
    print(
        "agbox: the sandbox settings changed since you last approved them:",
        file=sys.stderr,
    )
    for name in FILES:
        if current[name] != approved[name]:
            diff = difflib.unified_diff(
                (approved[name] or "").splitlines(),
                (current[name] or "").splitlines(),
                f"{name} (approved)",
                f"{name} (now)",
                lineterm="",
            )
            sys.stderr.writelines(f"{shown(line)}\n" for line in diff)
            sys.stderr.write("\n")
    confirm(interactive)
    approve(config, git=False)


def shown(line: str) -> str:
    """`line` as it may be shown in a terminal: control characters (escape
    sequences could erase or redraw what the text says) as visible codes."""
    return "".join(
        c
        if c == "\t" or unicodedata.category(c)[0] != "C"
        else c.encode("unicode_escape").decode("ascii")
        for c in line
    )


def confirm(interactive: bool | None) -> None:
    if interactive is None:
        interactive = sys.stdin.isatty()
    if not interactive:
        raise ConfigError("not started; review the settings, then run `agbox approve`")
    try:
        answer = input("agbox: start with these settings? [y/N] ").strip().lower()
    except EOFError:  # Ctrl-D: no
        print(file=sys.stderr)
        answer = ""
    if answer not in ("y", "yes"):
        raise ConfigError("not started; the settings were not approved")


def approve(config: Config, git: bool = True) -> None:
    """Store the settings as they were loaded into `config` as approved and,
    with `git`, what git in the folder would run as it is now (see gitguard).
    Approving a settings change at a start leaves git out: gitguard shows and
    asks about its own changes."""
    from . import gitguard

    folder = store(config)
    if git:
        gitguard.save(folder, gitguard.findings(config.root))
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "path").write_text(str(config.config_dir) + "\n", encoding="utf-8")
    for name, text in _current(config).items():
        target = folder / name
        if text is None:
            target.unlink(missing_ok=True)
        else:
            target.write_text(text, encoding="utf-8")


def _current(config: Config) -> dict[str, str | None]:
    """The settings as loaded; a Config built by hand has no texts: read them."""
    if config.texts:
        return {name: config.texts.get(name) for name in FILES}
    return _read(config.config_dir)


def _read(folder: Path) -> dict[str, str | None]:
    return {
        name: (folder / name).read_text(encoding="utf-8")
        if (folder / name).is_file()
        else None
        for name in FILES
    }
