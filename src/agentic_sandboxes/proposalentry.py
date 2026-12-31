# SPDX-License-Identifier: GPL-3.0-or-later
"""What every part of the agent's proposal is made of (see proposal.py)."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Any

from .errors import AgboxError

MAX_ENTRIES = 20
MAX_WHY = 300
MAX_VALUE = 2000


class ProposalError(AgboxError):
    """A proposal agbox won't apply; the message says why."""


@dataclass(frozen=True)
class Entry:
    value: str
    why: str


def entries(data: dict[str, Any], key: str) -> list[Any]:
    """The list under `key`, unchecked but for its length."""
    value = data.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise ProposalError(f"proposal: `{key}` must be a list of entries")
    if len(value) > MAX_ENTRIES:
        raise ProposalError(f"proposal: `{key}` has more than {MAX_ENTRIES} entries")
    return value


def reason(item: dict[str, Any], where: str, value: str) -> str:
    """The entry's `why`, as one line."""
    why = item.get("why")
    if not isinstance(why, str) or not why.strip():
        raise ProposalError(f"{where}: `{value[:60]}` needs its reason in `why`")
    return one_line(why)


def control(char: str) -> bool:
    return unicodedata.category(char)[0] == "C"


def one_line(text: str) -> str:
    """A reason as one line, fit for a YAML comment and a terminal."""
    words = "".join(" " if control(c) else c for c in text).split()
    line = " ".join(words)
    return line if len(line) <= MAX_WHY else line[: MAX_WHY - 1] + "…"
