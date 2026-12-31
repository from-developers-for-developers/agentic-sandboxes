# SPDX-License-Identifier: GPL-3.0-or-later
"""A few terminal widgets for `agbox init` and `agbox pull`: menus and
checkboxes driven by the arrow keys, text prompts, and some decoration.
Standard library only.
"""

from __future__ import annotations

import os
import select as _select
import shutil
import sys
import termios
import tty
import unicodedata
from collections.abc import Callable, Sequence
from typing import TextIO

BANNER = r"""
   ▄▀█ █▀▀ █▄▄ █▀█ ▀▄▀
   █▀█ █▄█ █▄█ █▄█ █░█

   agentic-sandboxes
"""

# Below this, a terminal's reported width is not believable.
MIN_COLUMNS = 20
DEFAULT_COLUMNS = 80
# Lines of the screen a list leaves for what is around it.
ROWS_KEPT = 6


class AbortedError(Exception):
    pass


class Terminal:
    """The interactive UI. Wizard code only uses these methods, so tests can
    stand in a scripted object with the same ones."""

    def __init__(self, out: TextIO | None = None) -> None:
        self.out = out or sys.stdout
        self.color = self.out.isatty() and not os.environ.get("NO_COLOR")

    # ---- styling
    def _c(self, code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.color else text

    def bold(self, text: str) -> str:
        return self._c("1", text)

    def dim(self, text: str) -> str:
        return self._c("2", text)

    def accent(self, text: str) -> str:
        return self._c("36", text)

    def good(self, text: str) -> str:
        return self._c("32", text)

    def warn(self, text: str) -> str:
        return self._c("33", text)

    def bad(self, text: str) -> str:
        return self._c("31", text)

    def write(self, text: str = "") -> None:
        self.out.write(text + "\n")
        self.out.flush()

    # ---- decoration
    def banner(self) -> None:
        for line in BANNER.splitlines():
            self.write(self.accent(line))
        self.write(self.dim("   ↑/↓ move · space toggle · enter confirm · ctrl-c quit"))

    def step(self, number: int, total: int, title: str, hint: str = "") -> None:
        bar = "━" * number + self.dim("━" * (total - number))
        self.write()
        self.write(
            f" {self.accent('◆')} {self.bold(title)}  {self.dim(f'{number}/{total}')} "
            f"{self.accent(bar)}"
        )
        for line in hint.splitlines():
            self.write(f"   {self.dim(line)}")

    def note(self, text: str) -> None:
        for line in text.splitlines():
            self.write(f"   {self.warn('!')} {line}")

    def done(self, text: str) -> None:
        self.write(f"   {self.good('✔')} {text}")

    def box(self, title: str, lines: Sequence[str]) -> None:
        width = max([len(title) + 2] + [len(line) for line in lines]) + 2
        self.write()
        self.write(self.accent(f" ╭─ {title} " + "─" * (width - len(title) - 3) + "╮"))
        for line in lines:
            self.write(self.accent(" │ ") + line.ljust(width - 2) + self.accent(" │"))
        self.write(self.accent(" ╰" + "─" * width + "╯"))

    def _window(self, rows: list[str], cursor: int) -> list[str]:
        """The rows around the cursor that fit the screen: a redraw can't go
        back to a line that scrolled away."""
        height = shutil.get_terminal_size((DEFAULT_COLUMNS, 24)).lines
        room = max((height if height > 0 else 24) - ROWS_KEPT, 3)
        if len(rows) <= room:
            return rows
        first = min(max(cursor - room // 2, 0), len(rows) - room)
        above, below = first, len(rows) - room - first
        return [
            self.dim(f"    ↑ {above} more" if above else ""),
            *rows[first : first + room],
            self.dim(f"    ↓ {below} more" if below else ""),
        ]

    # ---- questions
    def select(self, options: Sequence[str], default: int = 0) -> int:
        cursor = default

        def lines() -> list[str]:
            rows = [
                (self.accent("  ❯ ● ") + self.bold(_fit(o, 6)))
                if i == cursor
                else ("    ○ " + _fit(o, 6))
                for i, o in enumerate(options)
            ]
            return self._window(rows, cursor)

        with _Live(self) as live:
            live.draw(lines())
            while True:
                key = _read_key()
                if key in ("up", "k"):
                    cursor = (cursor - 1) % len(options)
                elif key in ("down", "j"):
                    cursor = (cursor + 1) % len(options)
                elif key == "enter":
                    live.clear()
                    self.done(options[cursor])
                    return cursor
                live.draw(lines())

    def checkbox(
        self,
        options: Sequence[str],
        checked: Sequence[bool],
        need_one: bool = False,
        look: Callable[[int], None] | None = None,
    ) -> list[int]:
        """The options checked at enter. look: what `d` shows of one."""
        cursor = 0
        state = list(checked)
        message = ""

        def lines() -> list[str]:
            rows = []
            for i, option in enumerate(options):
                mark = self.good("■") if state[i] else "□"
                pointer = self.accent("❯") if i == cursor else " "
                option = _fit(option, 6)
                rows.append(
                    f"  {pointer} {mark} "
                    + (self.bold(option) if i == cursor else option)
                )
            rows = self._window(rows, cursor)
            keys = "    a: all/none" + ("   d: differences" if look else "")
            rows.append(
                self.dim(f"{keys}   {sum(state)} of {len(state)} checked")
                + (f"   {self.warn(message)}" if message else "")
            )
            return rows

        with _Live(self) as live:
            live.draw(lines())
            while True:
                key = _read_key()
                message = ""
                if key in ("up", "k"):
                    cursor = (cursor - 1) % len(options)
                elif key in ("down", "j"):
                    cursor = (cursor + 1) % len(options)
                elif key == "space":
                    state[cursor] = not state[cursor]
                elif key == "a":
                    state = [not all(state)] * len(state)
                elif key == "d" and look is not None:
                    live.clear()
                    look(cursor)
                elif key == "enter":
                    if need_one and not any(state):
                        message = "choose at least one"
                    else:
                        live.clear()
                        chosen = [o for o, s in zip(options, state, strict=True) if s]
                        names = ", ".join(_plain(o) for o in chosen)
                        if _fit(names, 5) != names:
                            names = f"{len(chosen)} of {len(options)}"
                        self.done(names if chosen else self.dim("none"))
                        return [i for i, s in enumerate(state) if s]
                live.draw(lines())

    def text(self, prompt: str, default: str = "") -> str:
        suffix = f" {self.dim('(' + default + ')')}" if default else ""
        try:
            answer = input(f"   {self.accent('›')} {prompt}{suffix}: ").strip()
        except EOFError:
            raise AbortedError() from None
        return answer or default

    def confirm(self, prompt: str, default: bool = True) -> bool:
        hint = "Y/n" if default else "y/N"
        while True:
            answer = self.text(f"{prompt} [{hint}]").lower()
            if not answer:
                return default
            if answer in ("y", "yes", "n", "no"):
                return answer.startswith("y")


def columns() -> int:
    """The terminal's width."""
    found = shutil.get_terminal_size((DEFAULT_COLUMNS, 24)).columns
    return found if found >= MIN_COLUMNS else DEFAULT_COLUMNS  # some report 0


def width(text: str) -> int:
    """The columns `text` takes: two for a wide character."""
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def cell(text: str, columns: int) -> str:
    """`text` in exactly `columns`: cut with an ellipsis, or padded."""
    if width(text) > columns:
        while text and width(text) > columns - 1:
            text = text[:-1]
        text += "…" if columns > 0 else ""
    return text + " " * (columns - width(text))


def diff_line(line: str, color: bool) -> str:
    """A unified diff's line, coloured by what it says."""
    codes = {"+": "32", "-": "31", "@": "36"}
    code = "1" if line.startswith(("+++ ", "--- ")) else codes.get(line[:1])
    return f"\x1b[{code}m{line}\x1b[0m" if color and code else line


def _fit(text: str, indent: int) -> str:
    """Cut to one terminal line: the redraw counts lines, so none may wrap."""
    width = columns() - indent - 1
    return text if len(text) <= width else text[: max(width - 1, 1)] + "…"


def _plain(text: str) -> str:
    """The option's name without its explanation."""
    return text.split("  ")[0]


class Screen:
    """The whole terminal, drawn anew as it changes and given back as it was;
    the keys pressed meanwhile."""

    def __init__(self, terminal: Terminal) -> None:
        self.t = terminal
        self._drawn: list[str] = []

    def __enter__(self) -> Screen:
        self.t.out.write("\x1b[?1049h\x1b[?25l")
        return self

    def __exit__(self, *exc: object) -> None:
        self.t.out.write("\x1b[?25h\x1b[?1049l")
        self.t.out.flush()

    def size(self) -> tuple[int, int]:
        """(columns, rows)."""
        rows = shutil.get_terminal_size((DEFAULT_COLUMNS, 24)).lines
        return columns(), rows if rows > 0 else 24

    def draw(self, lines: list[str]) -> None:
        """Lines no wider than the screen, and no more than its rows."""
        if lines != self._drawn:
            # No newline after the last: it would scroll the first away.
            text = "\x1b[K\r\n".join(lines)
            self.t.out.write(f"\x1b[H{text}\x1b[K\x1b[J")
            self.t.out.flush()
            self._drawn = lines

    def key(self, wait: float) -> str | None:
        return _read_key(wait)


class _Live:
    """Redraws a block of lines in place; hides the cursor meanwhile."""

    def __init__(self, terminal: Terminal) -> None:
        self.t = terminal
        self.height = 0

    def __enter__(self) -> _Live:
        self.t.out.write("\x1b[?25l")
        return self

    def draw(self, lines: list[str]) -> None:
        self.clear()
        self.t.out.write("\n".join(lines) + "\n")
        self.t.out.flush()
        self.height = len(lines)

    def clear(self) -> None:
        if self.height:
            self.t.out.write(f"\x1b[{self.height}F\x1b[J")
            self.height = 0

    def __exit__(self, *exc: object) -> None:
        self.t.out.write("\x1b[?25h")
        self.t.out.flush()


_ARROWS = {"A": "up", "B": "down", "C": "right", "D": "left"}
_SEQUENCES = {
    **{f"{lead}{end}".encode(): key for lead in "[O" for end, key in _ARROWS.items()},
    **{f"{lead}H".encode(): "home" for lead in "[O"},
    **{f"{lead}F".encode(): "end" for lead in "[O"},
    b"[5~": "pageup",
    b"[6~": "pagedown",
    b"[Z": "backtab",
}


def _read_key(wait: float | None = None) -> str | None:
    """The next key pressed; None when none is within `wait` seconds."""
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd, termios.TCSANOW)  # keep keys typed ahead
        if wait is not None and not _select.select([fd], [], [], wait)[0]:
            return None
        char = os.read(fd, 1)
        if not char:  # end of input: nothing more will come
            raise AbortedError()
        if char == b"\x1b":
            sequence = b""
            while _select.select([fd], [], [], 0.03)[0]:
                sequence += os.read(fd, 1)
            return _SEQUENCES.get(sequence, "escape")
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    if char in (b"\x03", b"\x04"):
        raise AbortedError()
    if char in (b"\r", b"\n"):
        return "enter"
    if char == b" ":
        return "space"
    if char == b"\t":
        return "tab"
    return char.decode(errors="ignore").lower()
