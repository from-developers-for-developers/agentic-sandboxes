# SPDX-License-Identifier: GPL-3.0-or-later
"""security.inject, in the sandbox's proxy: which requests get which secret,
and where in them.

A rule names one address and, in requests to it, the fields of a form or a
JSON body and the parameters of the query that may hold a secret. A secret
goes in only where the whole value is its placeholder: anywhere else the
placeholder stays what it is, so it can't be posted somewhere the agent reads
it back from. Headers are set whether the client sent them or not.

A field may also take passwords made here (Creator): a placeholder that names
none of the settings' secrets becomes a password calculated from a master
secret and that name, the same each time, so that none needs to be kept.

What a server answers is masked: a secret it repeats, as it is or as a page,
a URL or JSON would write it, is starred out.

Installed beside the proxy as agbox_inject.py. Standard library only; it runs
on whatever Python the image has (3.7 or later).
"""

from __future__ import annotations

import base64
import binascii
import hmac
import html
import json
import re
import struct
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, unquote, unquote_plus, urlsplit

# The largest body read whole to look for a placeholder in; a login is tiny.
BODY_LIMIT = 1024 * 1024
# The longest line that gives a chunk's size.
CHUNK_LINE_LIMIT = 8192
FORM = "application/x-www-form-urlencoded"
# Shorter ones would star out ordinary words of a page.
MASKED_LENGTH = 6
# What stands for a secret in the sandbox, its name after it; and the names a
# password is made for.
PLACEHOLDER = "agbox:secret:"
CREATED = "created"  # in a rule, for a password made here
CREATED_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")
# A master someone could guess would give away every password made from it.
MASTER_LENGTH = 20
# Made passwords remembered, to star them out of answers.
CREATED_KEPT = 200
UPPER, LOWER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"
DIGITS, SIGNS = "0123456789", "!@#$"
TOTP_SCHEME = "otpauth"
TOTP_DIGITS = (6, 7, 8)
TOTP_HASHES = {"SHA1": "sha1", "SHA256": "sha256", "SHA512": "sha512"}


class Totp:
    """A 2FA secret (RFC 6238), from its otpauth:// link or its bare base32
    text; ValueError when it is neither."""

    def __init__(self, text: str) -> None:
        self.digits, self.period, self.hash = 6, 30, "sha1"
        secret = text
        if is_totp(text):
            parts = urlsplit(text)
            if parts.netloc.lower() != "totp":
                raise ValueError("only time-based codes (otpauth://totp)")
            given = {k.lower(): v for k, v in parse_qsl(parts.query)}
            secret = given.get("secret", "")
            self.digits = int(given.get("digits", "6"))
            self.period = int(given.get("period", "30"))
            self.hash = TOTP_HASHES.get(given.get("algorithm", "SHA1").upper(), "")
        if self.digits not in TOTP_DIGITS or self.period <= 0 or not self.hash:
            raise ValueError("a kind of 2FA code agbox doesn't know")
        plain = re.sub(r"[\s-]", "", secret).upper().rstrip("=")
        try:
            self.key = base64.b32decode(plain + "=" * (-len(plain) % 8))
        except binascii.Error:
            raise ValueError("not a 2FA secret (base32)") from None
        if not self.key:
            raise ValueError("the 2FA secret is empty")

    def code(self, now: float | None = None) -> str:
        step = int((time.time() if now is None else now) // self.period)
        digest = hmac.new(self.key, struct.pack(">Q", step), self.hash).digest()
        at = digest[-1] & 0x0F
        number = struct.unpack(">I", digest[at : at + 4])[0] & 0x7FFFFFFF
        return str(number % 10**self.digits).zfill(self.digits)


def is_totp(text: str) -> bool:
    return text.lower().startswith(TOTP_SCHEME + "://")


class Secret:
    """A secret and the placeholder that stands for it in the sandbox."""

    def __init__(self, placeholder: str, value: str, totp: bool = False) -> None:
        self.placeholder = placeholder
        self.text = value
        self.totp = Totp(value) if totp else None

    def value(self) -> str:
        return self.text if self.totp is None else self.totp.code()

    def replaces(self, text: str) -> str | None:
        """What goes in the place of `text`; None: it stays."""
        return self.value() if text == self.placeholder else None


def created_password(master: str, name: str) -> str:
    """The password made for `name`: 20 characters, with one of each kind that
    sites ask for first. Never change how: every account registered with one
    would be locked out."""
    digest = hmac.new(
        master.encode("utf-8"),
        b"agbox created password 1\0" + name.encode("utf-8"),
        "sha256",
    ).digest()
    left = int.from_bytes(digest, "big")
    found = ""
    for signs in (UPPER, LOWER, DIGITS, SIGNS, *[UPPER + LOWER + DIGITS] * 16):
        left, at = divmod(left, len(signs))
        found += signs[at]
    return found


class Creator:
    """Makes the passwords of names that aren't `taken` (the settings' own
    secrets, in any case: a slip there must not pass for a new name), and
    remembers the last ones, for the answers to be masked."""

    def __init__(self, master: str, taken: Iterable[str]) -> None:
        if len(master) < MASTER_LENGTH:
            raise ValueError(
                f"the master secret is shorter than {MASTER_LENGTH} characters"
            )
        self.master = master
        self.taken = {name.lower() for name in taken}
        self.made: dict[str, Secret] = {}
        self.lock = threading.Lock()

    def password(self, name: str) -> str | None:
        """None: no password is made for this name."""
        if not CREATED_NAME.fullmatch(name) or name.lower() in self.taken:
            return None
        return created_password(self.master, name)

    def replaces(self, text: str) -> str | None:
        if not text.startswith(PLACEHOLDER):
            return None
        password = self.password(text[len(PLACEHOLDER) :])
        if password is not None:
            with self.lock:
                self.made.pop(password, None)
                self.made[password] = Secret(text, password)
                while len(self.made) > CREATED_KEPT:
                    del self.made[next(iter(self.made))]
        return password

    def secrets(self) -> list[Secret]:
        with self.lock:
            return list(self.made.values())


class Field:
    """What may go into one field: some secrets, and passwords made."""

    def __init__(
        self, secrets: Iterable[Secret], creator: Creator | None = None
    ) -> None:
        self.sources: tuple[Secret | Creator, ...] = tuple(secrets)
        if creator is not None:
            self.sources += (creator,)

    def replaces(self, text: str) -> str | None:
        for source in self.sources:
            value = source.replaces(text)
            if value is not None:
                return value
        return None


class Address:
    """Paths of security.limits: one exactly; `*` for one part of a path and
    `**` for everything below; or after `~` a regular expression, for the
    whole path. ValueError (re.error) when it is none."""

    def __init__(self, text: str) -> None:
        self.exact = None if text[:1] == "~" or "*" in text else unquote(text)
        if text[:1] == "=":  # an address named elsewhere: exact, `*` and all
            self.exact = unquote(text[1:])
        if text[:1] == "~":
            self.pattern = re.compile(text[1:])
        else:
            self.pattern = re.compile("/".join(map(_part, text.split("/"))))

    def matches(self, path: str) -> bool:
        plain = unquote(path)
        if self.exact is not None:
            return plain == self.exact
        # What a server may read as another path than this compares: dot
        # segments (`..;` too), backslashes, a second round of escapes.
        if re.search(r"(^|/)\.\.?(;|/|$)|[\\%\x00-\x1f\x7f]", plain):
            return False
        return self.pattern.fullmatch(plain) is not None


def _part(text: str) -> str:
    """One part of a path with wildcards, as a regular expression."""
    if text == "**":
        return ".*"
    if "**" in text:
        raise ValueError("`**` is a whole part of a path")
    if text == "*":
        return "[^/]+"
    return "[^/]*".join(re.escape(unquote(piece)) for piece in text.split("*"))


class Limit:
    """security.limits for one host: the methods that reach it, at `paths`
    alone when there are any, and exceptions, each a method at an address."""

    def __init__(
        self,
        methods: Iterable[str],
        allowed: Iterable[tuple[str, str]],
        paths: Iterable[str] = (),
    ) -> None:
        self.methods = tuple(methods)
        self.allowed = tuple((method, Address(path)) for method, path in allowed)
        self.paths = tuple(Address(path) for path in paths)

    def passes(self, method: str, path: str) -> bool:
        listed = not self.paths or any(each.matches(path) for each in self.paths)
        # OPTIONS: what a browser asks before some requests; it changes nothing.
        if listed and (method == "OPTIONS" or method in self.methods):
            return True
        return any(
            method in (allowed, "OPTIONS") and address.matches(path)
            for allowed, address in self.allowed
        )


class Rule:
    """One address of security.inject and what goes into its requests."""

    def __init__(
        self,
        path: str,
        methods: Iterable[str] = (),
        headers: dict[str, tuple[str, Secret]] | None = None,
        fields: dict[str, Field] | None = None,
        query: dict[str, Secret] | None = None,
    ) -> None:
        self.path = path
        self.methods = tuple(methods)
        # Header name -> (the text before the secret, the secret).
        self.headers = dict(headers or {})
        self.fields = dict(fields or {})
        self.query = dict(query or {})

    def applies(self, method: str) -> bool:
        return not self.methods or method in self.methods

    def is_at(self, path: str) -> bool:
        """Whether `path` is the rule's address itself, for a swap."""
        return unquote(path) == unquote(self.path)

    def is_over(self, path: str) -> bool:
        """Whether `path` is at or below it, for a header."""
        below = unquote(self.path).rstrip("/")
        plain = unquote(path)
        return plain == below or plain.startswith(below + "/")


def swap_pairs(
    text: str, wanted: Mapping[str, Secret | Field]
) -> tuple[str, list[str]]:
    """`name=value&…` with the placeholders of `wanted` swapped, and what went
    in; every other pair stays as it was written."""
    pairs, swapped = [], []
    for pair in text.split("&"):
        name, sep, value = pair.partition("=")
        place = wanted.get(unquote_plus(name)) if sep else None
        secret = None if place is None else place.replaces(unquote_plus(value))
        if secret is not None:
            pair = name + "=" + quote_plus(secret)
            swapped.append(secret)
        pairs.append(pair)
    return "&".join(pairs), swapped


def swap_json(
    body: bytes, wanted: Mapping[str, Secret | Field]
) -> tuple[bytes, list[str]]:
    """A JSON body with the placeholders of `wanted` (nested keys as `a.b`)
    swapped, and what went in. Written anew only when one was; a body that
    isn't JSON, or gives a key twice, is left alone."""
    try:
        data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return body, []
    swapped = []
    for name, place in wanted.items():
        *parents, last = name.split(".")
        holder = data
        for key in parents:
            holder = holder.get(key) if isinstance(holder, dict) else None
        value = holder.get(last) if isinstance(holder, dict) else None
        secret = place.replaces(value) if isinstance(value, str) else None
        if secret is not None:
            holder[last] = secret
            swapped.append(secret)
    return (json.dumps(data).encode("ascii") if swapped else body), swapped


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a key given twice")
    return found


def swap_body(
    content_type: str, body: bytes, wanted: Mapping[str, Secret | Field]
) -> tuple[bytes, list[str]]:
    """The body, its placeholders swapped as its type says."""
    kind = content_type.partition(";")[0].strip().lower()
    if kind == FORM:
        # latin-1 keeps every byte as it is.
        text, swapped = swap_pairs(body.decode("latin-1"), wanted)
        return text.encode("latin-1"), swapped
    if kind == "application/json" or kind.endswith("+json"):
        return swap_json(body, wanted)
    return body, []


def swap_target(
    target: str, wanted: Mapping[str, Secret | Field]
) -> tuple[str, list[str]]:
    """The request's target, the placeholders in its query swapped."""
    path, sep, query = target.partition("?")
    if not sep:
        return target, []
    query, swapped = swap_pairs(query, wanted)
    return path + "?" + query, swapped


class Masker:
    """Stars out secrets in an answer as it passes, in parts of any size. As
    many stars as it had bytes, so that no length said before is wrong."""

    def __init__(self, secrets: Iterable[Secret]) -> None:
        written: set[bytes] = set()
        for secret in secrets:
            if len(secret.text) < MASKED_LENGTH:
                continue
            forms: list[Callable[[str], str]] = [
                str,
                quote,
                quote_plus,
                lambda text: quote(text, safe=""),
                html.escape,
                lambda text: json.dumps(text)[1:-1],
            ]
            written |= {form(secret.text).encode("utf-8") for form in forms}
        # The longest first: one may begin another.
        self.forms = sorted(written, key=lambda form: (-len(form), form))
        self.pattern = re.compile(b"|".join(map(re.escape, self.forms)))
        self.kept = b""

    def feed(self, data: bytes) -> bytes:
        """What can go on of the answer so far: last bytes that may begin a
        secret wait, and no others, so that a stream isn't held up."""
        if not self.forms:
            return data
        data = self.kept + data
        data = self.pattern.sub(lambda found: b"*" * len(found.group()), data)
        waiting = min(len(self.forms[0]) - 1, len(data))
        while waiting and not any(
            form.startswith(data[-waiting:]) for form in self.forms
        ):
            waiting -= 1
        ready = len(data) - waiting
        self.kept = data[ready:]
        return data[:ready]

    def end(self) -> bytes:
        data, self.kept = self.kept, b""
        return data


class Chunks:
    """A chunked body's content, as it comes in parts of any size; what
    follows its last chunk is left out."""

    def __init__(self) -> None:
        self.data = b""
        self.left = 0  # of the current chunk, its closing CRLF not counted
        self.closing = False  # that CRLF comes next
        self.done = False

    def feed(self, data: bytes) -> bytes:
        """The content in `data`; ValueError when it isn't chunked."""
        self.data += data
        found = []
        while not self.done:
            if self.left:
                part, self.data = self.data[: self.left], self.data[self.left :]
                if not part:
                    break
                found.append(part)
                self.left -= len(part)
                self.closing = not self.left
                continue
            line, sep, after = self.data.partition(b"\r\n")
            if not sep:
                if len(line) > CHUNK_LINE_LIMIT:
                    raise ValueError("a chunk's size line is too long")
                break
            self.data = after
            if self.closing:
                if line:
                    raise ValueError("a chunk does not end with CRLF")
                self.closing = False
                continue
            digits = line.partition(b";")[0].strip()
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,15}", digits):
                raise ValueError("bad chunk size")
            self.left = int(digits, 16)
            self.done = not self.left
        return b"".join(found)
