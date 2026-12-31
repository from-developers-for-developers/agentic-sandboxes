# SPDX-License-Identifier: GPL-3.0-or-later
"""Settings as TOML, for the agents that read it (Python only reads TOML)."""

from __future__ import annotations

import json
import math
from typing import Any

from .errors import ConfigError


def dumps(settings: dict[str, Any]) -> str:
    """One `key = value` line for each top-level setting, the tables in it
    inline: read the same, and with no section headers to get in order."""
    return "".join(
        f"{_key(key)} = {_value(value, str(key))}\n"
        for key, value in sorted(settings.items(), key=lambda item: str(item[0]))
    )


def _key(key: object) -> str:
    return _string(str(key))


def _value(value: Any, where: str) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int) or (isinstance(value, float) and math.isfinite(value)):
        return repr(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_value(v, where) for v in value) + "]"
    if isinstance(value, dict):
        entries = (f"{_key(k)} = {_value(v, f'{where}.{k}')}" for k, v in value.items())
        return "{" + ", ".join(entries) + "}"
    raise ConfigError(
        f"agent.settings: `{where}` can't be written as TOML: it takes texts, "
        "numbers, true or false, lists and mappings (a date goes in quotes)"
    )


def _string(text: str) -> str:
    """TOML's basic strings take JSON's escapes, but for a raw DEL."""
    return json.dumps(text, ensure_ascii=False).replace("\x7f", "\\u007f")
