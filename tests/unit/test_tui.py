# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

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
