# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox mcp-log`: the agent's calls to remote MCP servers (security.mcp_log)."""

from __future__ import annotations

import json
from collections import deque
from datetime import datetime
from typing import Any

from .. import approval, mcplog
from .. import config as cfg


def show(config: cfg.Config, server: str | None, last: int, as_json: bool) -> int:
    """The last `last` calls (0: all), one a line."""
    found = deque(
        (e for e in mcplog.entries(config) if server in (None, e.get("server"))),
        maxlen=last or None,
    )
    if not found:
        print(
            "agbox: no MCP call is logged here"
            + (
                f"; `security.mcp_log: short` (or full) in {cfg.CONFIG_NAME} logs them"
                if config.mcp_log == cfg.MCP_LOG_OFF
                else ""
            )
        )
        return 0
    for entry in found:
        # ASCII, so nothing a server sent reaches the terminal as it is.
        print(json.dumps(entry) if as_json else approval.shown(_line(entry)))
    return 0


def clear(config: cfg.Config) -> int:
    removed = mcplog.clear(config)
    print(f"agbox: removed the MCP log of {removed} session(s)")
    return 0


def _line(entry: dict[str, Any]) -> str:
    try:
        at = datetime.fromisoformat(str(entry.get("time")).replace("Z", "+00:00"))
        when = at.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        when = "?"
    if "server" not in entry:  # the log's own remark
        return f"{when}  {entry.get('note', '')}"
    what = entry.get("tool") or entry.get("method") or entry.get("http")
    outcome = "failed" if entry.get("failed") else str(entry.get("status") or "-")
    line = f"{when}  {entry['server']}  {what}  {outcome}  {entry.get('ms')} ms"
    if entry.get("missed"):
        line += f"  ({entry['missed']} before it could not be logged)"
    if entry.get("note"):
        line += f"  ({entry['note']})"
    for key in ("arguments", "result"):
        if key in entry:
            line += f"  {key}: {json.dumps(entry[key])}"
    return line
