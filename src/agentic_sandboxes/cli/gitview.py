# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox git`: the agent's branches and commits, a screen you go through with
the keys (agentwork.py does the work)."""

from __future__ import annotations

import subprocess
import threading
from collections.abc import Callable
from typing import TypeVar

from .. import agentwork, approval, tui, workspace
from .. import config as cfg
from ..agentwork import Branch, Commit
from ..errors import AgboxError
from . import workspace as workspace_cli

BRANCHES, COMMITS = 0, 1
Row = TypeVar("Row", Branch, Commit)
TABS = ("Branches", "New commits")
POLL = 0.25  # seconds until it looks whether the fetch ended
HASH = 8
DATE = 16
MAX_NAME = 40
CHROME = 8  # the lines around the list
KEYS = {
    BRANCHES: (
        "↑/↓ move · c check out · t take locally · tab commits · r refresh · q quit"
    ),
    COMMITS: "↑/↓ move · tab branches · r refresh · q quit",
}
STATES = {
    agentwork.NEW: "new",
    agentwork.SAME: "same as yours",
    agentwork.AHEAD: "+{} new",
    agentwork.BEHIND: "yours has it",
    agentwork.DIVERGED: "+{}, both changed",
}
STATE = 18
# A key's (kind of) step through the list, by its page.
MOVES: dict[str, Callable[[int], int]] = {
    "up": lambda page: -1,
    "k": lambda page: -1,
    "down": lambda page: 1,
    "j": lambda page: 1,
    "pageup": lambda page: -page,
    "pagedown": lambda page: page,
    "home": lambda page: -(10**9),
    "end": lambda page: 10**9,
}


def show(config: cfg.Config, terminal: bool) -> int:
    view = View(config, tui.Terminal())
    if not terminal:
        view.fetch()
        view.load()
        view.print()
        return 0
    try:
        done = view.run()
    except tui.AbortedError:
        done = view.done
    # The screen is gone: what was done stays readable.
    for line in done:
        print(f"agbox: {line}")
    return 0


class View:
    def __init__(self, config: cfg.Config, ui: tui.Terminal) -> None:
        self.config = config
        self.ui = ui
        self.clones = workspace.clones(config)
        self.start = workspace_cli.started_in or config.root
        self.branches: list[Branch] = []
        self.commits: list[Commit] = []
        self.tab = BRANCHES
        self.cursor = [0, 0]
        self.message = ""
        self.failed = False  # whether `message` says something went wrong
        self.done: list[str] = []
        self._fetching: threading.Thread | None = None
        self._problem = ""

    # ---- what there is

    def fetch(self) -> None:
        """The agent's latest commits, out of the sandbox; without Docker or a
        clone, what came out before is shown."""
        from .sandbox import agent_for

        try:
            workspace_cli.fetch_for_session(self.config, agent_for(self.config, None))
            self._problem = ""
        except (AgboxError, OSError, subprocess.SubprocessError) as error:
            self._problem = str(error)

    def load(self) -> None:
        """Read the lists; the cursor stays on its branch or commit."""
        at = [self._key(tab) for tab in (BRANCHES, COMMITS)]
        self.branches = _latest([b for c in self.clones for b in agentwork.branches(c)])
        self.commits = _latest([m for c in self.clones for m in agentwork.commits(c)])
        for tab, key in enumerate(at):
            keys = [_key(row) for row in self._rows(tab)]
            if key in keys:
                self.cursor[tab] = keys.index(key)
            self.cursor[tab] = max(min(self.cursor[tab], len(keys) - 1), 0)

    def _rows(self, tab: int) -> list[Branch] | list[Commit]:
        return self.branches if tab == BRANCHES else self.commits

    def _key(self, tab: int) -> object:
        rows = self._rows(tab)
        return _key(rows[self.cursor[tab]]) if rows else None

    # ---- the screen

    def run(self) -> list[str]:
        self.load()
        self._refresh()
        try:
            with tui.Screen(self.ui) as screen:
                while True:
                    if self._fetching and not self._fetching.is_alive():
                        self._fetching = None
                        self.load()
                    columns, rows = screen.size()
                    screen.draw(self.lines(columns, rows))
                    key = screen.key(POLL)
                    if key in ("q", "escape"):
                        return self.done
                    if key is not None:
                        self.press(key, max(rows - CHROME, 1))
        finally:
            if self._fetching:
                # Its helper is writing out of the sandbox: let it end.
                self._fetching.join()

    def _refresh(self) -> None:
        if self._fetching is None:
            self._fetching = threading.Thread(target=self.fetch, daemon=True)
            self._fetching.start()

    def press(self, key: str, page: int) -> None:
        count = len(self._rows(self.tab))
        if key in MOVES:
            moved = self.cursor[self.tab] + MOVES[key](page)
            self.cursor[self.tab] = max(min(moved, count - 1), 0)
            return
        self.message = ""
        if key in ("tab", "backtab", "left", "right"):
            self.tab = COMMITS if self.tab == BRANCHES else BRANCHES
        elif key == "r":
            self._refresh()
        elif self.tab == BRANCHES and count and key in ("c", "t"):
            branch = self.branches[self.cursor[BRANCHES]]
            self._act(
                (lambda: agentwork.checkout(branch, self.start))
                if key == "c"
                else (lambda: agentwork.take(branch))
            )

    def _act(self, action: Callable[[], str]) -> None:
        try:
            self.message, self.failed = approval.shown(action()), False
            self.done.append(self.message)
        except AgboxError as error:
            text = " ".join(str(error).split())
            self.message, self.failed = approval.shown(text), True
        self.load()

    def lines(self, columns: int, rows: int) -> list[str]:
        """The screen: never wider than `columns`, never more than `rows`."""
        ui = self.ui
        room = max(rows - CHROME, 1)
        width = columns - 1
        tabs = []
        for tab, title in enumerate(TABS):
            text = f" {title} {len(self._rows(tab))} "
            tabs.append(
                ui.accent(ui.bold(f"[{text}]")) if tab == self.tab else f" {text} "
            )
        top = "  agbox git"
        folder = f"  {approval.shown(self.config.root.name)}"
        status = "  fetching from the sandbox…" if self._fetching else ""
        head = ui.bold(tui.cell(top, min(len(top), width))) + ui.dim(
            tui.cell(folder + status, max(width - len(top), 0))
        )
        shown: list[Branch | Commit] = list(self._rows(self.tab))
        cursor = self.cursor[self.tab]
        first = min(max(cursor - room // 2, 0), max(len(shown) - room, 0))
        names = self._names_width(width)
        body = [
            self._row(row, i == cursor, names, width)
            for i, row in list(enumerate(shown))[first : first + room]
        ]
        if not shown:
            body = [ui.dim(tui.cell(f"    {self._empty()}", width))]
        body += [""] * (room - len(body))
        where = f"  {cursor + 1} of {len(shown)}" if len(shown) > room else ""
        note = self._note(width)
        keys = ui.dim(tui.cell(f"  {KEYS[self.tab]}", width))
        bar = "  " + "".join(tabs)
        if sum(len(t) + 6 for t in TABS) + 10 > width:
            bar = "  " + ui.accent(tui.cell(TABS[self.tab], max(width - 2, 0)))
        lines = [head, "", bar, "", *body, ui.dim(where), note, keys]
        return lines[-rows:]

    def _note(self, width: int) -> str:
        if self.message:
            paint = self.ui.warn if self.failed else self.ui.good
            mark = "!" if self.failed else "✔"
            return paint(tui.cell(f"  {mark} {self.message}", width))
        if self._problem and not self._fetching:
            text = " ".join(self._problem.split())
            line = f"  ! not fetched, as of before: {approval.shown(text)}"
            return self.ui.warn(tui.cell(line, width))
        return ""

    def _empty(self) -> str:
        if self._fetching:
            return "looking…"
        if self.tab == COMMITS and self.branches:
            return "none: your branches have all of the agent's commits"
        return "the agent has no commits of its own here yet"

    def _names_width(self, width: int) -> int:
        """The column of the branches' names: as wide as the widest."""
        rows = self._rows(self.tab)
        widest = max((tui.width(_name(row)) for row in rows), default=0)
        return min(widest, MAX_NAME, max(width // 3, 8))

    def _row(self, row: Branch | Commit, here: bool, names: int, width: int) -> str:
        """One line, its cells cut to what is left of the screen."""
        ui = self.ui
        subject = approval.shown(row.subject).replace("\t", " ")
        name = (tui.cell(_name(row), names), ui.bold if here else ui.accent)
        date = (tui.cell(row.date, DATE), ui.dim)
        short = (row.commit[:HASH], ui.warn)
        if isinstance(row, Branch):
            state = tui.cell(STATES[row.state].format(row.ahead), STATE)
            paint = {
                agentwork.NEW: ui.good,
                agentwork.AHEAD: ui.good,
                agentwork.DIVERGED: ui.bad,
            }.get(row.state, ui.dim)
            cells = [name, date, short, (state, paint)]
        else:
            cells = [date, short, name]
        line, left = (ui.accent("  ❯ ") if here else "    "), width - 4
        for text, paint in cells:
            if left <= 0:
                return line
            text = tui.cell(text, min(tui.width(text), left))
            line += paint(text)
            left -= tui.width(text) + 2
            line += "  " if left > 0 else ""
        subject = tui.cell(subject, max(left, 0))
        return line + (ui.bold(subject) if here else subject)

    def print(self) -> None:
        """Both lists, for no terminal: a line each, whole."""
        for tab, title in enumerate(TABS):
            rows = self._rows(tab)
            print(f"{title}: {len(rows)}")
            for row in rows:
                state = (
                    [STATES[row.state].format(row.ahead)]
                    if isinstance(row, Branch)
                    else []
                )
                cells = [row.date, row.commit[:HASH], _name(row), *state]
                print("  " + "  ".join([*cells, approval.shown(row.subject)]))
        if self._problem:
            print(f"not fetched, as of before: {approval.shown(self._problem)}")


def _latest(rows: list[Row]) -> list[Row]:
    return sorted(rows, key=lambda row: row.date, reverse=True)


def _key(row: Branch | Commit) -> object:
    return (row.clone.label, row.name if isinstance(row, Branch) else row.commit)


def _name(row: Branch | Commit) -> str:
    """Its branch, after its project when that is an added one."""
    name = row.name if isinstance(row, Branch) else row.branch
    return row.clone.label + approval.shown(name)
