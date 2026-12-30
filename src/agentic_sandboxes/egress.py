# SPDX-License-Identifier: GPL-3.0-or-later
"""The log of what a strict sandbox sent out, on this machine: every
connection its proxy made, where to and how many bytes each way
(sandbox_proxy.Egress writes it; sessionlogs.py keeps it).

It tells how much went where, never what: the proxy doesn't decrypt HTTPS.
With `security.outbound: open` there is none, as connections go past the proxy.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import sessionlogs
from .config import Config, cache_dir


@dataclass
class Connection:
    session: str  # the log's file, named by the session's start
    host: str
    port: int
    via: str  # the proxy's port: tunnel, http, agent API, git, MCP, API token
    opened: str
    last: str  # when its counts were last written
    sent: int = 0
    received: int = 0
    closed: bool = False


@dataclass
class Log:
    connections: list[Connection]  # in the order they opened
    missed: int  # lines that could not be written
    full: list[str]  # the sessions whose log ended early, by their start


def folder(config: Config) -> Path:
    return cache_dir() / "egress-log" / config.state_dir.name


def prepare(config: Config) -> None:
    sessionlogs.prepare(folder(config))


def clear(config: Config) -> int:
    return sessionlogs.clear(folder(config))


def read(config: Config) -> Log:
    log = Log([], 0, [])
    for file in sessionlogs.files(folder(config)):
        # A connection's lines hold its totals so far: the last one counts.
        found: dict[int, Connection] = {}
        for entry in sessionlogs.entries(file):
            log.missed += _number(entry, "missed")
            if "note" in entry:
                log.full.append(file.name)
            if "host" not in entry:
                continue
            number, at = _number(entry, "id"), str(entry.get("time"))
            connection = found.get(number)
            if connection is None:
                connection = found[number] = Connection(
                    file.name,
                    str(entry["host"]),
                    _number(entry, "port"),
                    str(entry.get("via")),
                    opened=at,
                    last=at,
                )
            connection.last = at
            connection.sent = _number(entry, "sent")
            connection.received = _number(entry, "received")
            connection.closed = entry.get("state") == "closed"
        log.connections += found.values()
    return log


def _number(entry: dict[str, Any], key: str) -> int:
    value = entry.get(key)
    return value if isinstance(value, int) else 0
