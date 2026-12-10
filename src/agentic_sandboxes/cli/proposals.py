# SPDX-License-Identifier: GPL-3.0-or-later
"""Asking you about what the agent proposed for its sandbox (proposal.py)."""

from __future__ import annotations

import contextlib
import sys
import termios

from .. import approval, proposal
from .. import config as cfg


def offer(config: cfg.Config) -> proposal.Applied | None:
    """Show the agent's proposal, if it left one, and apply it if you agree;
    what was applied, or None. One that can't be applied is said so and
    dropped; without a terminal, it waits for a start in one."""
    try:
        found = proposal.read(config)
    except proposal.ProposalError as error:
        _say(f"the agent's proposal was not applied: {_shown(error)}")
        proposal.clear(config)
        return None
    if found is None:
        return None
    if found.empty:
        _say("the agent proposed nothing the sandbox doesn't have already")
        proposal.clear(config)
        return None
    if not sys.stdin.isatty():
        _say("the agent left a proposal; start agbox in a terminal to review it")
        return None
    _say("the agent proposes these changes to its sandbox:")
    sys.stderr.writelines(f"  {line}\n" for line in proposal.describe(config, found))
    if not _yes("apply them and rebuild the sandbox?"):
        proposal.clear(config)
        _say("nothing changed; the proposal is dropped")
        return None
    try:
        applied = proposal.apply(config, found)
    except proposal.ProposalError as error:
        _say(f"nothing changed: {_shown(error)}")
        return None
    finally:
        proposal.clear(config)
    _say(f"applied: {approval.shown(applied.summary)}")
    return applied


def _say(text: str) -> None:
    print(f"agbox: {text}", file=sys.stderr, flush=True)


def _shown(error: Exception) -> str:
    """An error that quotes what the agent wrote, safe for the terminal."""
    return "\n".join(approval.shown(line) for line in str(error).split("\n"))


def _yes(question: str) -> bool:
    # Only what is typed after the question answers it: the agent's session
    # just ended on this terminal, and what it printed last can have the
    # terminal type a reply (or you typed ahead).
    with contextlib.suppress(termios.error, OSError, ValueError):
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    try:
        answer = input(f"agbox: {question} [y/N] ").strip().lower()
    except EOFError:  # Ctrl-D: no
        print(file=sys.stderr)
        answer = ""
    return answer in ("y", "yes")
