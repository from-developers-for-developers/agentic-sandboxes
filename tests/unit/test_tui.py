# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import io
import os
import re
from unittest import mock

import pytest

from agentic_sandboxes import tui


def test_end_of_input_stops_instead_of_spinning() -> None:
    with (
        mock.patch.object(tui.sys.stdin, "fileno", return_value=0),
        mock.patch.object(tui.termios, "tcgetattr", return_value=[]),
        mock.patch.object(tui.termios, "tcsetattr"),
        mock.patch.object(tui.tty, "setraw"),
        mock.patch.object(tui.os, "read", return_value=b""),
        pytest.raises(tui.AbortedError),
    ):
        tui._read_key()


def test_a_list_longer_than_the_screen_scrolls() -> None:
    out = io.StringIO()
    size = os.terminal_size((80, 16))
    looked: list[int] = []
    keys = ["down"] * 30 + ["d", "space", "enter"]
    with (
        mock.patch.object(tui.shutil, "get_terminal_size", return_value=size),
        mock.patch.object(tui, "_read_key", side_effect=keys),
    ):
        chosen = tui.Terminal(out).checkbox(
            [f"file{i}  new" for i in range(40)], [True] * 40, look=looked.append
        )
    assert chosen == [i for i in range(40) if i != 30]
    assert looked == [30]
    text = out.getvalue()
    # Never more lines than the screen: a redraw goes back over them all.
    heights = [int(n) for n in re.findall(r"\x1b\[(\d+)F", text)]
    assert max(heights) < size.lines
    last = text.rsplit("\x1b[J", 2)[-2]
    assert "file30" in last
    assert "↑" in last
    assert "39 of 40 checked" in last
