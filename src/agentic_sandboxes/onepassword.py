# SPDX-License-Identifier: GPL-3.0-or-later
"""Tokens read from 1Password at each start: `token: "op://vault/item/field"`.

agbox asks the 1Password CLI (`op read`), which the 1Password app unlocks
(Touch ID or your password) and keeps unlocked for a while, so a start reads
the token without it ever being stored by agbox. What is read goes where a
stored token does: to the proxy in the sandbox, never to the agent.
"""

from __future__ import annotations

import re
import shutil
import subprocess

from .errors import AgboxError

# A secret reference: op://vault/item/field or op://vault/item/section/field,
# each name of the characters 1Password allows there (spaces too); any other
# (an item named "Token (work)") takes the ID in place of the name.
_NAME = r"[A-Za-z0-9_.-](?:[A-Za-z0-9 _.-]*[A-Za-z0-9_.-])?"
REFERENCE = re.compile(rf"op://{_NAME}(?:/{_NAME}){{2,3}}")
SETUP = (
    "install the 1Password CLI (`brew install 1password-cli`) and turn on "
    "Settings › Developer › Integrate with 1Password CLI in the 1Password app"
)
TIMEOUT = 120  # seconds to approve the read in the 1Password app

# What this process already read: one approval serves a whole start.
_read: dict[str, str] = {}


def is_reference(text: object) -> bool:
    return isinstance(text, str) and REFERENCE.fullmatch(text) is not None


def read(reference: str) -> str:
    """The value at `reference`, from the 1Password CLI; stops with what to
    do when it can't be read (never with the value)."""
    if reference in _read:
        return _read[reference]
    op = shutil.which("op")
    if op is None:
        raise AgboxError(f"{reference}: the 1Password CLI is needed: {SETUP}")
    try:
        result = subprocess.run(
            [op, "read", "--no-newline", reference],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        raise AgboxError(
            f"{reference}: 1Password didn't answer within {TIMEOUT}s; approve "
            "the request in the 1Password app, then start again"
        ) from None
    value = result.stdout.strip()
    if result.returncode != 0 or not value:
        reason = result.stderr.strip().splitlines()[-1:] or ["no value"]
        raise AgboxError(
            f"{reference}: 1Password couldn't read it ({reason[0]}); check the "
            f"reference with `op read '{reference}'`, or: {SETUP}"
        )
    _read[reference] = value
    return value
