# SPDX-License-Identifier: GPL-3.0-or-later
"""The log of the agent's MCP calls on this machine (security.mcp_log): which
servers it covers, what the sandbox's proxy needs to write it
(sandbox_mcplog.py), and reading it. How it is kept: sessionlogs.py.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import sessionlogs
from .config import MCP_LOG_OFF, Config, cache_dir, mcp_token_host
from .sandbox_mcplog import is_sensitive
from .sessionlogs import KEPT_BYTES, KEPT_DAYS

# A header's or a variable's value is masked wherever it appears when it is
# this long: a shorter one (`true`, `info`) would mask ordinary words, unless
# its name says it is a secret.
SECRET_LENGTH = 8
NAMED_SECRET_LENGTH = 4


def folder(config: Config) -> Path:
    return cache_dir() / "mcp-log" / config.state_dir.name


def _why_not(entry: dict[str, Any]) -> str | None:
    """Why a server's calls can't be logged; None: they are."""
    if "url" not in entry:
        return "it runs in the sandbox"
    if entry.get("type") != "http":
        return "an sse server's calls can't go through the proxy's port"
    if mcp_token_host(entry["url"]) is None:
        return "only https URLs on a host name without a port are"
    return None


def servers(config: Config, agent: str) -> dict[str, dict[str, Any]]:
    """The servers whose calls are logged, by name: where the proxy sends
    them, and whether it adds a token. None with the log off."""
    if config.mcp_log == MCP_LOG_OFF:
        return {}
    return {
        name: {
            "host": urlsplit(entry["url"]).netloc,
            "path": urlsplit(entry["url"]).path or "/",
            "token": "auth" in entry,
        }
        for name, entry in (config.mcp_servers(agent) or {}).items()
        if _why_not(entry) is None
    }


def warnings(config: Config, agent: str) -> list[str]:
    """What security.mcp_log doesn't cover here, to say at each start."""
    if config.mcp_log == MCP_LOG_OFF:
        return []
    entries = config.mcp_servers(agent)
    if entries is None:
        return [
            f"security.mcp_log: no MCP call is logged: `agent.mcp` doesn't list "
            f"{agent}, so its servers are not agbox's"
        ]
    return [
        f"security.mcp_log: the calls to {name} are not logged ({reason})"
        for name, entry in entries.items()
        for reason in [_why_not(entry)]
        if reason is not None
    ]


def _secrets(config: Config, agent: str) -> list[str]:
    """The values of agent.mcp's headers and variables, to mask wherever a
    call repeats them (`auth:` tokens the proxy has already)."""
    found = []
    for entry in (config.mcp_servers(agent) or {}).values():
        for name, value in {**entry.get("env", {}), **entry.get("headers", {})}.items():
            # `Bearer abc`: the token alone too.
            for part in (value, value.rpartition(" ")[2]):
                least = NAMED_SECRET_LENGTH if is_sensitive(name) else SECRET_LENGTH
                if len(part) >= least:
                    found.append(part)
    return sorted(set(found))


def setup(config: Config, agent: str) -> str:
    """What the proxy reads (sandbox_proxy.mcp_log): never the agent's, as it
    names values to mask."""
    return json.dumps(
        {
            "servers": servers(config, agent),
            "mask": config.mcp_log_mask,
            "secrets": _secrets(config, agent),
        }
    )


def prepare(config: Config) -> None:
    sessionlogs.prepare(folder(config), KEPT_DAYS, KEPT_BYTES)


def files(config: Config) -> list[Path]:
    return sessionlogs.files(folder(config))


def entries(config: Config) -> Iterator[dict[str, Any]]:
    """The entries logged, the oldest session first."""
    for file in files(config):
        yield from sessionlogs.entries(file)


def clear(config: Config) -> int:
    return sessionlogs.clear(folder(config))
