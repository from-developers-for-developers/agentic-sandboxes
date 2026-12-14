# SPDX-License-Identifier: GPL-3.0-or-later
"""Tokens read from 1Password at each start: `token: "op://vault/item/field"`.

agbox asks the 1Password CLI (`op read`), which the 1Password app unlocks
(Touch ID or your password) and keeps unlocked for a while, so a start reads
the token without it ever being stored by agbox. What is read goes where a
stored token does: to the proxy in the sandbox, never to the agent.

The app's approval lets `op` read your whole account for a while. With a
1Password service account stored (`agbox auth 1password set`), `op` reads
as that account instead, which reads only the vaults it was given: its
token goes to each `op` agbox runs, in that process's environment alone,
and the app is never asked.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess

from . import credentials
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
# Where the service account's token is stored (credentials.store): a name no
# agent's or `auth` entry's can be.
SERVICE_ACCOUNT = "1password-service-account"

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
    account = credentials.load(SERVICE_ACCOUNT)
    environment = None
    if account is not None:
        # The account alone: never the app's approval of your whole account.
        environment = {
            **os.environ,
            "OP_SERVICE_ACCOUNT_TOKEN": account,
            "OP_BIOMETRIC_UNLOCK_ENABLED": "false",
        }
    try:
        result = subprocess.run(
            [op, "read", "--no-newline", reference],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            env=environment,
        )
    except subprocess.TimeoutExpired:
        raise AgboxError(
            f"{reference}: 1Password didn't answer within {TIMEOUT}s"
            + (
                ""
                if account
                else "; approve the request in the 1Password app, then start again"
            )
        ) from None
    value = result.stdout.strip()
    if result.returncode != 0 or not value:
        reason = result.stderr.strip().splitlines()[-1:] or ["no value"]
        if account is not None:
            raise AgboxError(
                f"{reference}: 1Password's service account couldn't read it "
                f"({reason[0]}); it reads only the vaults it was given: put the "
                "item in one of them, or remove the account with `agbox auth "
                "1password clear`"
            )
        raise AgboxError(
            f"{reference}: 1Password couldn't read it ({reason[0]}); check the "
            f"reference with `op read '{reference}'`, or: {SETUP}"
        )
    _read[reference] = value
    return value
