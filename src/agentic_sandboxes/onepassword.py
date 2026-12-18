# SPDX-License-Identifier: GPL-3.0-or-later
"""Tokens read from 1Password at each start: `token: "op://vault/item/field"`.

agbox asks the 1Password CLI (`op inject` for all a start needs at once,
`op read` for one alone), which the 1Password app unlocks (Touch ID or your
password) and keeps unlocked for a while, so a start reads the token without
it ever being stored by agbox. What is read goes where a
stored token does: to the proxy in the sandbox, never to the agent.

The app's approval lets `op` read your whole account for a while. With a
1Password service account stored (`agbox auth 1password set`), `op` reads
as that account instead, which reads only the vaults it was given: its
token goes to each `op` agbox runs, in that process's environment alone,
and the app is never asked.

`agbox init` also lists your vaults here, to choose where a new SSH key
goes, and the service account's, to warn when it could read that key.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
from dataclasses import dataclass
from typing import TypeGuard

from . import credentials, progress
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


def is_reference(text: object) -> TypeGuard[str]:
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
    environment = None if account is None else _as_service_account(account)
    try:
        result = subprocess.run(
            [op, "read", "--no-newline", reference],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            env=environment,
        )
    except subprocess.TimeoutExpired:
        raise _unanswered(reference, account) from None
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


def read_all(references: list[str]) -> None:
    """Read the references ahead, for read() to find, with one `op inject`:
    `op` signs in once for all of them, where each `op read` signs in anew
    (with a service account, a round trip to 1Password of a second or more
    each; with the app, one approval asked for once). When `op inject`
    fails, nothing is kept: read() then asks for each reference alone and
    says which one 1Password couldn't read, and why."""
    wanted = [r for r in dict.fromkeys(references) if r not in _read]
    if len(wanted) <= 1:
        return  # one `op read` is as quick, and says what went wrong
    op = shutil.which("op")
    if op is None:
        return  # read() says how to get it
    # A reference holds no `{`, `}`, `$` or line break (REFERENCE): it can't
    # end the template's {{ }} or make `op inject` read anything else.
    if not all(is_reference(r) for r in wanted):
        raise AssertionError("only secret references are read from 1Password")
    account = credentials.load(SERVICE_ACCOUNT)
    environment = None if account is None else _as_service_account(account)
    # Each value between lines of a marker no value can hold by chance.
    marker = secrets.token_hex(16)
    template = "".join(
        f"{marker}:{i}\n{{{{ {reference} }}}}\n{marker}:{i}\n"
        for i, reference in enumerate(wanted)
    )
    progress.note(f"reading {len(wanted)} references from 1Password at once")
    try:
        result = subprocess.run(
            [op, "inject"],
            input=template,
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            env=environment,
        )
    except subprocess.TimeoutExpired:
        raise _unanswered(", ".join(wanted), account) from None
    if result.returncode != 0:
        return
    shape = "".join(f"{marker}:{i}\n(.*?)\n{marker}:{i}\n" for i in range(len(wanted)))
    output = result.stdout if result.stdout.endswith("\n") else result.stdout + "\n"
    found = re.fullmatch(shape, output, re.DOTALL)
    if found is None:
        return
    values = [value.strip() for value in found.groups()]
    if not all(values):
        return  # read() says which is empty
    _read.update(zip(wanted, values, strict=True))


def _unanswered(what: str, account: str | None) -> AgboxError:
    return AgboxError(
        f"{what}: 1Password didn't answer within {TIMEOUT}s"
        + (
            ""
            if account
            else "; approve the request in the 1Password app, then start again"
        )
    )


@dataclass(frozen=True)
class Vault:
    id: str
    name: str
    type: str = ""  # as `op` reports it (PERSONAL, EVERYONE, USER_CREATED…), if it does


def vaults() -> list[Vault]:
    """Your vaults, through the 1Password app (which may ask to unlock); none
    when `op` can't list them."""
    op = shutil.which("op")
    if op is None:
        return []
    try:
        result = subprocess.run(
            [op, "vault", "list", "--format=json"],
            stdout=subprocess.PIPE,  # 1Password may ask to unlock: keep the terminal
            text=True,
            timeout=TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_vaults(result.stdout) if result.returncode == 0 else []


def service_account_vaults() -> set[str] | None:
    """The IDs of the vaults the stored service account reads; None when none
    is stored. Stops (AgboxError) when it can't list them."""
    account = credentials.load(SERVICE_ACCOUNT)
    if account is None:
        return None
    op = shutil.which("op")
    if op is None:
        raise AgboxError(f"the 1Password CLI is needed: {SETUP}")
    try:
        result = subprocess.run(
            [op, "vault", "list", "--format=json"],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            env=_as_service_account(account),
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise AgboxError(f"could not run 1Password's `op`: {error}") from None
    if result.returncode != 0:
        reason = result.stderr.strip().splitlines()[-1:] or ["no reason given"]
        raise AgboxError(f"the service account's vaults weren't listed ({reason[0]})")
    return {vault.id for vault in parse_vaults(result.stdout)}


def parse_vaults(output: str) -> list[Vault]:
    """The vaults in `op vault list --format=json` output."""
    try:
        items = json.loads(output)
    except ValueError:
        return []
    return [
        Vault(
            item["id"],
            item["name"],
            item["type"] if isinstance(item.get("type"), str) else "",
        )
        for item in (items if isinstance(items, list) else [])
        if isinstance(item, dict)
        and isinstance(item.get("id"), str)
        and isinstance(item.get("name"), str)
    ]


def _as_service_account(account: str) -> dict[str, str]:
    """`op`'s environment to act as the service account alone: never with
    the app's approval of your whole account."""
    return {
        **os.environ,
        "OP_SERVICE_ACCOUNT_TOKEN": account,
        "OP_BIOMETRIC_UNLOCK_ENABLED": "false",
    }
