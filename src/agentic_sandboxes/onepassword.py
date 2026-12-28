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
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeGuard

from . import credentials, progress
from .config import config_home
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
# The field of an API Credential item that holds the secret.
CREDENTIAL = "credential"

# What this process already read: one approval serves a whole start.
_read: dict[str, str] = {}


def available() -> bool:
    """Whether you use 1Password here: its app is installed, or `op` has an
    account to read with. Asks 1Password for no secret. An AgboxError when
    the Keychain won't say whether a service account is stored."""
    if _app() or credentials.load(SERVICE_ACCOUNT) is not None:
        return True
    op = shutil.which("op")
    if op is None:
        return False
    try:
        result = subprocess.run(
            [op, "account", "list"], capture_output=True, text=True, timeout=5
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and bool(result.stdout.strip())


def _app() -> bool:
    if sys.platform != "darwin":
        return shutil.which("1password") is not None
    folders = (Path("/Applications"), Path.home() / "Applications")
    return any((folder / "1Password.app").is_dir() for folder in folders)


@dataclass(frozen=True)
class Item:
    """An item of a vault, by name: nothing of what it holds."""

    id: str
    title: str


@dataclass(frozen=True)
class Field:
    """A field of an item that has a value: its name and secret reference,
    never the value."""

    label: str
    reference: str
    concealed: bool  # 1Password hides it, as it does passwords and tokens


def items(vault: str) -> list[Item]:
    """The items of a vault, by title, for `agbox init` to choose from."""
    data = _json(["item", "list", f"--vault={vault}"], f"the vault {vault}")
    found = [
        Item(entry["id"], str(entry.get("title") or entry["id"]))
        for entry in data
        if isinstance(entry, dict) and isinstance(entry.get("id"), str)
    ]
    return sorted(found, key=lambda item: item.title.casefold())


def fields(vault: str, item: Item) -> list[Field]:
    """The fields of an item that hold something. `op` gives the values with
    them: they are dropped here."""
    data = _json(["item", "get", item.id, f"--vault={vault}"], item.title)
    return [field for _, field in _fields(data)]


def create(vault: str, title: str, token: str, user: str = "") -> str:
    """Make an API Credential item in a vault with `token` in its
    `credential` field; that field's secret reference. The token goes to
    `op` on its standard input, never as an argument others could see."""
    item = {
        "title": title,
        "category": "API_CREDENTIAL",
        "fields": [
            {"id": "username", "type": "STRING", "label": "username", "value": user},
            {
                "id": CREDENTIAL,
                "type": "CONCEALED",
                "label": CREDENTIAL,
                "value": token,
            },
        ],
    }
    data = _json(
        ["item", "create", f"--vault={vault}", "-"],
        f"a new item in the vault {vault}",
        json.dumps(item),
        "make",
    )
    for field_id, field in _fields(data):
        if field_id == CREDENTIAL:
            return field.reference
    raise AgboxError(
        f"1Password made {title} in {vault}, but didn't say where its token is: "
        "choose the item from the list"
    )


def _fields(data: list[Any]) -> list[tuple[object, Field]]:
    """The fields with a value of an item as `op` prints it, by their IDs."""
    entry = data[0] if data and isinstance(data[0], dict) else {}
    held = entry.get("vault")
    vault_id = held.get("id") if isinstance(held, dict) else None
    found: list[tuple[object, Field]] = []
    for field in entry.get("fields") or []:
        if not isinstance(field, dict) or not field.get("value"):
            continue
        # 1Password's own reference; by IDs when a name can't be in one.
        section = field.get("section")
        section_id = section.get("id") if isinstance(section, dict) else None
        parts = [vault_id, entry.get("id"), section_id, field.get("id")]
        by_id = "op://" + "/".join(str(p) for p in parts if p)
        reference = next(
            (r for r in (field.get("reference"), by_id) if is_reference(r)), None
        )
        if reference is not None:
            label = str(field.get("label") or field.get("id"))
            concealed = field.get("type") == "CONCEALED"
            found.append((field.get("id"), Field(label, reference, concealed)))
    return found


def last_vault() -> str:
    """The vault `agbox init` used last, to propose again; "" for none."""
    try:
        text = _vault_file().read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return ""
    return text if text.isprintable() else ""


def remember_vault(vault: str) -> None:
    credentials.write_private(_vault_file(), vault + "\n")


def _vault_file() -> Path:
    return config_home() / "1password" / "vault"


def _json(
    args: list[str], what: str, stdin: str | None = None, doing: str = "read"
) -> list[Any]:
    """What an `op` command prints, as JSON (one object: a list of it)."""
    op = shutil.which("op")
    if op is None:
        raise AgboxError(f"the 1Password CLI is needed: {SETUP}")
    account = credentials.load(SERVICE_ACCOUNT)
    try:
        result = subprocess.run(
            [op, *args, "--format=json"],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            env=None if account is None else _as_service_account(account),
        )
    except subprocess.TimeoutExpired:
        raise _unanswered(what, account) from None
    if result.returncode != 0:
        reason = result.stderr.strip().splitlines()[-1:] or ["no reason given"]
        raise AgboxError(f"{what}: 1Password couldn't {doing} it ({reason[0]})")
    try:
        data = json.loads(result.stdout or "[]")
    except ValueError:
        raise AgboxError(f"{what}: 1Password's answer can't be read") from None
    return data if isinstance(data, list) else [data]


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


def _as_service_account(account: str) -> dict[str, str]:
    """`op`'s environment to act as the service account alone: never with
    the app's approval of your whole account."""
    return {
        **os.environ,
        "OP_SERVICE_ACCOUNT_TOKEN": account,
        "OP_BIOMETRIC_UNLOCK_ENABLED": "false",
    }
