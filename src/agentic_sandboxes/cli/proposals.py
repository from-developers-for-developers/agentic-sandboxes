# SPDX-License-Identifier: GPL-3.0-or-later
"""Asking you about what the agent proposed for its sandbox (proposal.py)."""

from __future__ import annotations

import contextlib
import getpass
import sys
import termios

from .. import approval, auth, credentials, gitrepos, proposal, setupproposal
from .. import config as cfg
from ..errors import AgboxError


def offer(
    config: cfg.Config, wide: bool = False, refused: list[str] | None = None
) -> proposal.Applied | None:
    """Show the agent's proposal, if it left one, and apply it if you agree;
    what was applied, or None. One that can't be applied is said so and
    dropped, its problem added to `refused`; without a terminal, it waits for
    a start in one. wide: the agent sets the sandbox up (agentsetup.py), and
    may propose more."""
    try:
        found = proposal.read(config, wide)
        after = proposal.preview(config, found) if wide and found else None
    except proposal.ProposalError as error:
        if refused is not None:
            refused.append(str(error))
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
        places: dict[str, dict[str, str]] = {}
        secrets: dict[str, str] = {}
        if after is not None:
            places, secrets = _tokens(after, found)
            if found.empty:
                _say("nothing changed: all it proposed needed a token")
                return None
        applied = proposal.apply(config, found, places)
    except proposal.ProposalError as error:
        _say(f"nothing changed: {_shown(error)}")
        return None
    finally:
        proposal.clear(config)
    for name, secret in secrets.items():
        try:
            credentials.store(applied.config.auth[name].token_name, secret)
        except AgboxError as error:  # the start asks for it again
            _say(f"the token of `{name}` was not stored: {_shown(error)}")
    _say(f"applied: {approval.shown(applied.summary)}")
    return applied


def _tokens(
    after: cfg.Config, found: proposal.Proposal
) -> tuple[dict[str, dict[str, str]], dict[str, str]]:
    """Ask for each token the proposal needs that isn't stored: where each is
    kept (`auth` entries), and those to store. What gets no token is taken out
    of the proposal."""
    from .. import tui
    from . import initialization
    from .auth import ask_secret

    places: dict[str, dict[str, str]] = {}
    secrets: dict[str, str] = {}
    without: set[str] = set()
    remotes = gitrepos.read(after.root)
    for item in found.more:
        token = item.token
        if token is None or token.auth in {*places, *secrets, *without}:
            continue
        entry = after.auth[token.auth]
        how = auth.how_to_get(after, token.auth)
        bearer = (
            item.key == setupproposal.MCP and item.value["auth"]["send"] == "bearer"
        )
        if bearer:  # no user name goes with it
            how = auth.MCP_HOW_TO_GET.partition(";")[0]
        try:
            if credentials.load(entry.token_name) is not None:
                _say(f"the token of `{token.auth}` is stored already")
                places[token.auth] = entry.written
                continue
            _say(f"a token for {approval.shown(token.where)}: {how}")
            place = initialization.place_token(
                tui.Terminal(), token.where, token.host, how
            )
            if place is not None:
                places[token.auth] = place
                continue
            alone = bearer or auth.token_alone(after, token.auth, remotes)
            secret = ask_secret(
                token.auth,
                lambda prompt: input(f"agbox: {prompt}"),
                lambda prompt: getpass.getpass(f"agbox: {prompt}"),
                alone,
            )
            if secret is not None:
                secrets[token.auth] = credentials.checked(secret)
        except (AgboxError, tui.AbortedError) as error:
            _say(_shown(error) or "stopped")
        if token.auth not in secrets:
            _say(f"no token for {approval.shown(token.where)}: left out")
            without.add(token.auth)
    left_out = [i for i in found.more if i.token and i.token.auth in without]
    found.more = [i for i in found.more if i not in left_out]
    # Nor the domains allowed for those alone.
    for host, why in setupproposal.hosts(left_out):
        found.domains = [d for d in found.domains if (d.value, d.why) != (host, why)]
    return places, secrets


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
