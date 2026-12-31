# SPDX-License-Identifier: GPL-3.0-or-later
"""Going through changes one at a time: each shown by itself, each agreed to.

For whatever the agent can bring about: what it proposes for its sandbox
(proposal.py), and settings or build inputs that differ from the approved ones
(approval.py, buildguard.py). A no to any of them stops; the caller applies
nothing before the last yes.

What is shown may be the agent's text. Control characters are shown as codes,
nothing is cut, and every line of it has a mark before it (`+`, `-`, `│`, or
`↪` where one was too long for the screen), so it can't pass for agbox's own.
"""

from __future__ import annotations

import contextlib
import difflib
import sys
import termios
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass

from . import approval, tui

NEW, OLD, SAME = "+", "-", "│"
WRAPPED = "↪"
MAX_WIDTH = 100
LABEL = 9  # the column of "Why" and "Careful"
CONTEXT = 3  # lines shown around a file's change


@dataclass(frozen=True)
class Change:
    title: str  # what it does, in agbox's words
    where: str  # the setting and file, or the list, it goes to
    body: tuple[tuple[str, str], ...]  # (NEW, OLD or SAME, text)
    why: str = ""
    careful: tuple[str, ...] = ()  # what it lets in or out


def body(new: str, old: str = "") -> tuple[tuple[str, str], ...]:
    """A value, after the one it replaces, a line each."""
    return tuple(
        (mark, line)
        for mark, text in ((OLD, old), (NEW, new))
        for line in text.split("\n")
        if text
    )


def of_texts(
    title: str, name: str, before: str | None, after: str | None
) -> list[Change]:
    """What differs between two texts of the file `name`, each place apart;
    at least one change, since the caller found them different."""
    old, new = _lines(before), _lines(after)
    matcher = difflib.SequenceMatcher(None, old, new, autojunk=False)
    found = []
    careful = ("the file is not there any more",) if after is None else ()
    for group in matcher.get_grouped_opcodes(CONTEXT):
        lines: list[tuple[str, str]] = []
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                lines += [(SAME, line) for line in new[j1:j2]]
            else:
                lines += [(OLD, line) for line in old[i1:i2]]
                lines += [(NEW, line) for line in new[j1:j2]]
        place = f"{name}, line {group[0][3] + 1}"
        found.append(Change(title, place, tuple(lines), careful=careful))
    if not found:
        note = "only line endings, or whether the file is there, changed"
        found.append(Change(title, name, (), careful=(note,)))
    return found


def _lines(text: str | None) -> list[str]:
    # Not splitlines(): it breaks lines at more characters than a Dockerfile
    # does, so one of them turned into a newline would go unseen.
    return text.removesuffix("\n").split("\n") if text else []


def show(changes: Sequence[Change]) -> None:
    """Every change, without asking."""
    for number, change in enumerate(changes, 1):
        _card(tui.Terminal(sys.stderr), change, number, len(changes))


def agreed(changes: Sequence[Change], then: str) -> bool:
    """Show each change and ask about it; True once every one has a yes. The
    first no stops. then: what the last yes does ("apply it")."""
    ui = tui.Terminal(sys.stderr)
    total = len(changes)
    if total > 1:
        ui.write(ui.dim("  One at a time; a no to any stops, and changes nothing."))
    for number, change in enumerate(changes, 1):
        _card(ui, change, number, total)
        question = "Agree?" if number < total else f"Agree, and {then}?"
        if not _yes(question):
            place = f" at {number} of {total}" if total > 1 else ""
            ui.write(f"  {ui.bad('✗')} stopped{place}")
            return False
        ui.write(f"  {ui.good('✔')} agreed")
    return True


def _yes(question: str) -> bool:
    # Only what is typed after the question answers it: the agent's session
    # may just have ended on this terminal, and what it printed last can have
    # the terminal type a reply (or you typed ahead).
    with contextlib.suppress(termios.error, OSError, ValueError):
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    while True:
        try:
            answer = input(f"  {question} [y/n] ").strip().lower()
        except EOFError:  # Ctrl-D: no
            print(file=sys.stderr)
            return False
        if answer in ("y", "yes", "n", "no"):
            return answer.startswith("y")


def _card(ui: tui.Terminal, change: Change, number: int, total: int) -> None:
    width = min(tui.columns(), MAX_WIDTH) - 1
    head = f"── {number} of {total} "
    ui.write()
    ui.write(ui.accent(head + "─" * max(width - len(head), 0)))
    ui.write()
    for line in wrap(change.title, width - 2):
        ui.write("  " + ui.bold(line))
    for line in wrap(change.where, width - 2):
        ui.write("  " + ui.dim(line))
    ui.write()
    paint = {NEW: ui.good, OLD: ui.bad, SAME: ui.dim}
    for mark, text in change.body:
        for i, line in enumerate(wrap(text, width - 6)):
            ui.write("    " + paint[mark](f"{WRAPPED if i else mark} {line}"))
    if change.body:
        ui.write()
    if change.why:
        _labelled(ui, ui.bold("Why".ljust(LABEL)), change.why, width)
    for text in change.careful:
        _labelled(ui, ui.warn("Careful".ljust(LABEL)), text, width)
    if change.why or change.careful:
        ui.write()


def _labelled(ui: tui.Terminal, label: str, text: str, width: int) -> None:
    for i, line in enumerate(wrap(text, width - 2 - LABEL)):
        ui.write("  " + (" " * LABEL if i else label) + line)


def wrap(text: str, width: int) -> list[str]:
    """`text`, safe for a terminal, in lines of at most `width` columns, broken
    after a space where there is one; no character is left out."""
    text = approval.shown(text).replace("\t", "    ")
    width = max(width, 10)
    lines: list[str] = []
    while True:
        used = space = 0
        for end, char in enumerate(text):
            used += 2 if unicodedata.east_asian_width(char) in "WF" else 1
            if used > width:
                break
            if char == " ":
                space = end + 1
        else:
            return [*lines, text]
        cut = space or end
        lines.append(text[:cut])
        text = text[cut:]
