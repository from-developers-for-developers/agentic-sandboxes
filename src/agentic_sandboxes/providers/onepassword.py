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
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, TypeGuard

from .. import progress
from ..errors import AgboxError
from .base import Account, Field, Item, PasswordManager, Store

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
SERVICE_ACCOUNT = Account(
    stored_as="1password-service-account",
    title="1Password service account",
    how_to_get=(
        "the token of a 1Password service account that reads only the "
        "vault holding agbox's tokens (1Password › Developer › Service "
        "accounts, or `op service-account create`)"
    ),
    with_it=(
        "op:// tokens are read with the 1Password service account stored "
        "here (`agbox auth 1password clear` removes it)"
    ),
    without_it=(
        "op:// tokens are read through the 1Password app, which lets op read "
        "your whole account for a while; `agbox auth 1password set` stores a "
        "service account that reads only its own vaults"
    ),
    stored="op:// tokens are read with it, never through the 1Password app",
    removed="op:// tokens are read through the 1Password app again",
)
# The field of an API Credential item that holds the secret.
CREDENTIAL = "credential"


class OnePassword(PasswordManager):
    name = "1password"
    title = "1Password"
    place = "Vault"
    setup = SETUP
    reference_form = "op://vault/item/field"
    user_form = "op://vault/item/username"
    reference_note = (
        "names of letters, digits, spaces, `-`, `_` and `.`; for another, the "
        "item's ID, from `op item get NAME --format json`"
    )
    account = SERVICE_ACCOUNT

    def __init__(self, store: Callable[[], Store]) -> None:
        self._store = store  # where the service account's token is
        # What this process already read: one approval serves a whole start.
        self._values: dict[str, str] = {}

    def _account(self) -> str | None:
        """The service account's token. An AgboxError when the Keychain won't
        say whether there is one: never the app in its place."""
        return self._store().read(SERVICE_ACCOUNT.stored_as)

    def ready(self) -> bool:
        return shutil.which("op") is not None

    def available(self) -> bool:
        """Whether you use 1Password here: its app is installed, or `op` has an
        account to read with. Asks 1Password for no secret. An AgboxError when
        the Keychain won't say whether a service account is stored."""
        if self._app() or self._account() is not None:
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

    def items(self, place: str) -> list[Item]:
        """The items of a vault, by title, for `agbox init` to choose from."""
        data = self._json(["item", "list", f"--vault={place}"], f"the vault {place}")
        found = [
            Item(entry["id"], str(entry.get("title") or entry["id"]))
            for entry in data
            if isinstance(entry, dict) and isinstance(entry.get("id"), str)
        ]
        return sorted(found, key=lambda item: item.title.casefold())

    def fields(self, place: str, item: Item) -> list[Field]:
        """The fields of an item that hold something. `op` gives the values with
        them: they are dropped here."""
        data = self._json(["item", "get", item.id, f"--vault={place}"], item.title)
        return [field for _, field in _fields(data)]

    def create(self, place: str, title: str, token: str, user: str = "") -> str:
        """Make an API Credential item in a vault with `token` in its
        `credential` field; that field's secret reference. The token goes to
        `op` on its standard input, never as an argument others could see."""
        item = {
            "title": title,
            "category": "API_CREDENTIAL",
            "fields": [
                {
                    "id": "username",
                    "type": "STRING",
                    "label": "username",
                    "value": user,
                },
                {
                    "id": CREDENTIAL,
                    "type": "CONCEALED",
                    "label": CREDENTIAL,
                    "value": token,
                },
            ],
        }
        data = self._json(
            ["item", "create", f"--vault={place}", "-"],
            f"a new item in the vault {place}",
            json.dumps(item),
            "make",
        )
        for field_id, field in _fields(data):
            if field_id == CREDENTIAL:
                return field.reference
        raise AgboxError(
            f"1Password made {title} in {place}, but didn't say where its token is: "
            "choose the item from the list"
        )

    def _json(
        self,
        args: list[str],
        what: str,
        stdin: str | None = None,
        doing: str = "read",
    ) -> list[Any]:
        """What an `op` command prints, as JSON (one object: a list of it)."""
        op = shutil.which("op")
        if op is None:
            raise AgboxError(f"the 1Password CLI is needed: {SETUP}")
        account = self._account()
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

    def is_reference(self, text: object) -> TypeGuard[str]:
        return _is_reference(text)

    def read(self, key: str) -> str:
        """The value at `key`, from the 1Password CLI; stops with what to
        do when it can't be read (never with the value)."""
        if key in self._values:
            return self._values[key]
        op = shutil.which("op")
        if op is None:
            raise AgboxError(f"{key}: the 1Password CLI is needed: {SETUP}")
        account = self._account()
        environment = None if account is None else _as_service_account(account)
        try:
            result = subprocess.run(
                [op, "read", "--no-newline", key],
                capture_output=True,
                text=True,
                timeout=TIMEOUT,
                env=environment,
            )
        except subprocess.TimeoutExpired:
            raise _unanswered(key, account) from None
        value = result.stdout.strip()
        if result.returncode != 0 or not value:
            reason = result.stderr.strip().splitlines()[-1:] or ["no value"]
            if account is not None:
                raise AgboxError(
                    f"{key}: 1Password's service account couldn't read it "
                    f"({reason[0]}); it reads only the vaults it was given: put the "
                    "item in one of them, or remove the account with `agbox auth "
                    "1password clear`"
                )
            raise AgboxError(
                f"{key}: 1Password couldn't read it ({reason[0]}); check the "
                f"reference with `op read '{key}'`, or: {SETUP}"
            )
        self._values[key] = value
        return value

    def read_ahead(self, references: Iterable[str]) -> None:
        """Read the references ahead, for read() to find, with one `op inject`:
        `op` signs in once for all of them, where each `op read` signs in anew
        (with a service account, a round trip to 1Password of a second or more
        each; with the app, one approval asked for once). When `op inject`
        fails, nothing is kept: read() then asks for each reference alone and
        says which one 1Password couldn't read, and why."""
        wanted = [r for r in dict.fromkeys(references) if r not in self._values]
        if len(wanted) <= 1:
            return  # one `op read` is as quick, and says what went wrong
        op = shutil.which("op")
        if op is None:
            return  # read() says how to get it
        # A reference holds no `{`, `}`, `$` or line break (REFERENCE): it can't
        # end the template's {{ }} or make `op inject` read anything else.
        if not all(self.is_reference(r) for r in wanted):
            raise AssertionError("only secret references are read from 1Password")
        account = self._account()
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
        shape = "".join(
            f"{marker}:{i}\n(.*?)\n{marker}:{i}\n" for i in range(len(wanted))
        )
        output = result.stdout if result.stdout.endswith("\n") else result.stdout + "\n"
        found = re.fullmatch(shape, output, re.DOTALL)
        if found is None:
            return
        values = [value.strip() for value in found.groups()]
        if not all(values):
            return  # read() says which is empty
        self._values.update(zip(wanted, values, strict=True))

    def _app(self) -> bool:
        if sys.platform != "darwin":
            return shutil.which("1password") is not None
        folders = (Path("/Applications"), Path.home() / "Applications")
        return any((folder / "1Password.app").is_dir() for folder in folders)


def _is_reference(text: object) -> TypeGuard[str]:
    return isinstance(text, str) and REFERENCE.fullmatch(text) is not None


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
            (r for r in (field.get("reference"), by_id) if _is_reference(r)), None
        )
        if reference is not None:
            label = str(field.get("label") or field.get("id"))
            concealed = field.get("type") == "CONCEALED"
            found.append((field.get("id"), Field(label, reference, concealed)))
    return found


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
