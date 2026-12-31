# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox my`: your personal sandbox, from any folder (see personal.py).

  agbox my              start the agent there; the first time, set it up
  agbox my COMMAND …    any other command there: resume, pull, push, bash, …

The first time asks which agent runs there, how much of the internet it
reaches, when files cross, and for the agent's token, if none is stored.
"""

from __future__ import annotations

from .. import docker, personal
from ..agents import AGENTS
from ..errors import AgboxError
from . import initialization


def ready(terminal: bool) -> int:
    """Make the sandbox's folder when it isn't there; 0: go on."""
    if not personal.exists():
        if not terminal:
            raise AgboxError(
                "your personal sandbox isn't set up yet: run `agbox my` in a "
                "terminal first"
            )
        docker.require_docker()
        code = _set_up()
        if code:
            return code
    personal.complete()
    return 0


def _set_up() -> int:
    # Only here: the terminal UI is not needed for anything else.
    from .. import tui, wizard

    ui = tui.Terminal()
    root = personal.folder()
    ui.banner()
    ui.write()
    ui.write(f"   Your personal sandbox, for no project in particular: {root}")
    ui.write("   The agent sees that folder's copy and nothing else of this machine.")
    ui.write()
    agents = list(AGENTS.values())
    try:
        ui.write("   Which agent runs there? `agbox my init` adds the other later.")
        agent = agents[ui.select([each.title for each in agents], 0)]
        ui.write()
        ui.write("   What may it reach on the internet?")
        choice = ui.select(
            [
                "Listed domains only  recommended; more with `agbox my allow DOMAIN`",
                "The whole internet  it could also send anything it reads anywhere",
            ],
            0,
        )
        ui.write()
        ui.write(
            f"   When do files in {personal.FILES}/ cross between you and the agent?"
        )
        live = ui.select(
            [
                "When you agree  at the end of a session, or `agbox my pull` and "
                "`push`",
                "By themselves  within seconds, both ways; the agent's arrive unasked",
            ],
            0,
        )
    except (tui.AbortedError, KeyboardInterrupt):
        print("\nagbox: stopped; nothing was written")
        return 130
    written = personal.create(
        agent.name,
        "open" if choice == 1 else "strict",
        initialization.proposed_settings(agent),
        live=live == 1,
    )
    personal.complete()
    initialization.write_generated(root, written)
    initialization.offer_tokens(ui, wizard.Answers(agents=[agent.name]))
    ui.done(f"made {root}")
    ui.write()
    ui.write(f"   Files for the agent go in {root / personal.FILES}; what it leaves")
    if live == 1:
        ui.write("   there arrives by itself: open it as you would a download.")
    else:
        ui.write("   there is shown to you when a session ends, to keep or not.")
    ui.write(f"   Later: {ui.accent('agbox my')}, {ui.accent('agbox my resume')}.")
    ui.write()
    return 0
