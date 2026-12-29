# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox egress-log`: where a strict sandbox's connections went, and how much
was sent."""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from datetime import datetime

from .. import approval, egress
from .. import config as cfg

KIB = 1024
HTTPS_PORT = 443  # left out of what is shown


def show(config: cfg.Config, last: int | None, as_json: bool) -> int:
    """The totals per destination, the most sent first; with `last`, that many
    of the latest connections (0: all), one a line. `as_json`: connections."""
    log = egress.read(config)
    if config.outbound != "strict":
        print(
            f"agbox: note: outbound is `{config.outbound}` in {cfg.CONFIG_NAME}: "
            "connections go past the proxy and are not logged",
            file=sys.stderr,
        )
    for session in log.full:
        print(
            f"agbox: warning: the log of the session started {approval.shown(session)} "
            "is full: what it sent after that is not in it",
            file=sys.stderr,
        )
    if log.missed:
        print(
            f"agbox: warning: {log.missed} line(s) could not be logged, so some "
            "counts may be too low",
            file=sys.stderr,
        )
    connections = log.connections[-last:] if last else log.connections
    if as_json:
        for connection in connections:
            print(json.dumps(asdict(connection)))
    elif not connections:
        print("agbox: no connection is logged here")
    elif last is None:
        _totals(connections)
    else:
        for c in connections:
            print(
                f"{_when(c.opened)}  {_place(c)}  {c.via}  sent {_size(c.sent)}  "
                f"received {_size(c.received)}" + ("" if c.closed else "  (not closed)")
            )
    return 0


def clear(config: cfg.Config) -> int:
    print(f"agbox: removed the egress log of {egress.clear(config)} session(s)")
    return 0


def _totals(connections: list[egress.Connection]) -> None:
    # Apart by port: a push through agbox's git port and a tunnel of the
    # agent's own to the same host are not the same thing.
    groups: dict[tuple[str, str], list[egress.Connection]] = {}
    for connection in connections:
        groups.setdefault((_place(connection), connection.via), []).append(connection)
    rows = [("destination", "via", "sent", "most at once", "received", "times", "last")]
    for (place, via), group in sorted(
        groups.items(), key=lambda item: -sum(c.sent for c in item[1])
    ):
        rows.append(
            (
                place,
                via,
                _size(sum(c.sent for c in group)),
                _size(max(c.sent for c in group)),
                _size(sum(c.received for c in group)),
                str(len(group)),
                _when(max(c.last for c in group)),
            )
        )
    widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
    for row in rows:
        cells = (cell.ljust(width) for cell, width in zip(row, widths, strict=True))
        print("  ".join(cells).rstrip())
    print(
        "\ntunnel, http: connections of the agent's own, with any credential it "
        "holds;\nagent API, git, MCP: through agbox's ports, with your tokens. "
        "What was sent is not\nknown. Each connection: agbox egress-log --last 50"
    )


def _place(connection: egress.Connection) -> str:
    # The agent chose the name: control characters could redraw the terminal.
    host = approval.shown(connection.host)
    return host if connection.port == HTTPS_PORT else f"{host}:{connection.port}"


def _when(text: str) -> str:
    try:
        at = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return "?"
    return at.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def _size(count: int) -> str:
    if count < KIB:
        return f"{count} B"
    size = float(count)
    for unit in ("KiB", "MiB", "GiB"):
        size /= KIB
        if size < KIB or unit == "GiB":
            break
    return f"{size:.1f} {unit}"
