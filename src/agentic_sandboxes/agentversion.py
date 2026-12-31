# SPDX-License-Identifier: GPL-3.0-or-later
"""Which version of an agent's CLI a sandbox image gets.

The version is part of the image recipe, so a newer one rebuilds the image
like any other change. The latest is asked for at most once a day, for every
folder together, and kept in agbox's cache; `agbox upgrade` asks at once.
"""

from __future__ import annotations

import http.client
import json
import re
import time
import urllib.request
from pathlib import Path

from . import private
from .agents import Agent
from .config import cache_dir
from .errors import AgboxError

CHECK_SECONDS = 24 * 3600
TIMEOUT = 5
ANSWER_LIMIT = 1 << 20
# It goes into a command run as root while the image is built: digits, dots
# and a plain suffix, whatever the server, the cache or a label says.
VERSION = re.compile(r"[0-9]{1,9}(\.[0-9]{1,9}){1,3}(-[0-9A-Za-z.]{1,40})?")


def checked(text: str | None) -> str | None:
    """`text` if it is a version, else None."""
    return text if text and VERSION.fullmatch(text) else None


def latest(agent: Agent, now: bool = False) -> str | None:
    """The agent's latest version, asked for unless that was done within a
    day (now: always); None: the agent has nowhere to ask."""
    if not agent.latest_url:
        return None
    path = _file(agent)
    if not now:
        try:
            fresh = 0 <= time.time() - path.stat().st_mtime < CHECK_SECONDS
        except OSError:
            fresh = False
        version = known(agent) if fresh else None
        if version:
            return version
    try:
        answer = _fetch(agent.latest_url)
        if agent.latest_key:
            found = json.loads(answer)
            answer = str(found.get(agent.latest_key)) if isinstance(found, dict) else ""
        version = checked(answer.strip())
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise AgboxError(
            f"could not ask for {agent.title}'s latest version ({error})"
        ) from None
    if version is None:
        raise AgboxError(
            f"{agent.latest_url} did not answer with {agent.title}'s version"
        )
    private.write(path, version + "\n")
    return version


def known(agent: Agent) -> str | None:
    """The latest version as last asked for, however long ago."""
    try:
        return checked(_file(agent).read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def _file(agent: Agent) -> Path:
    return cache_dir() / "agent-versions" / agent.name


def _fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=TIMEOUT) as answer:
        return str(answer.read(ANSWER_LIMIT).decode("utf-8"))
