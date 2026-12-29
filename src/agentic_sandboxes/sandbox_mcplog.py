#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The log of the agent's calls to remote MCP servers (security.mcp_log),
installed beside the proxy as /usr/local/bin/agbox_mcplog.py and written by it.

The proxy's API port sees each call in plain HTTP and hands copies of its
bytes here (Call); once the call is over, one line of JSON per message goes to
the file the entrypoint opened as root (Log), which the agent can't reach.

  short  time, server, method, tool, status, whether it failed, duration, sizes
  full   the arguments and results too, scrubbed first (Scrubber)

Headers and URLs never come here. Scrubbing is best effort: a secret in plain
words, under a name that doesn't say so, stays. What can't be read as MCP's
JSON is logged by its size alone. Standard library only; it runs on whatever
Python the image has.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import zlib
from collections.abc import Iterable
from typing import Callable

SHORT = "short"
FULL = "full"
MASK = "***"
# Names whose values are masked, wherever they are in the name, compared in
# lower case without `_`, `-` and the like: `apikey` covers X-API-Key.
SENSITIVE_PARTS = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "apikey",
    "accesskey",
    "privatekey",
    "credential",
    "authorization",
    "cookie",
)
# Those masked only as a word of the name (access_token, accessToken), since
# others hold them: max_tokens, author, shipping.
SENSITIVE_WORDS = frozenset(("token", "auth", "pwd", "pin", "otp", "session"))
# A name's words: snake, kebab and camel case, acronyms (APIToken).
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
# Secrets known by their format. Each repetition is bounded or can't restart
# inside itself, so a long text takes time in proportion to its length.
_FORMATS = (
    re.compile(
        r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----.*?"
        r"(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|\Z)",
        re.DOTALL,
    ),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{8,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{4,}"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{12,}"),
    re.compile(r"\bxox[a-z]-[A-Za-z0-9-]{8,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?"),
    re.compile(r"(?i)\bbearer\s{1,8}[A-Za-z0-9._~+/=-]{8,}"),
)
# https://user:password@host
_URL_LOGIN = re.compile(r"(?<=://)[^\s/@:]{0,256}:[^\s/@]{1,1024}@")
# `name=`, `name: ` and `"name": ` in a text, and the value after it.
_PAIR = re.compile(r"(?<![\w-])([\w-]{1,64})[\"']?\s{0,8}[:=]\s{0,8}")
_PAIR_VALUE = re.compile(
    r"\"(?:[^\"\\]|\\.)*(?:\"|\Z)|'[^']*(?:'|\Z)|[^\s\"'&,;]+", re.DOTALL
)
_LINE = re.compile(r"[^\r\n]*")
# JSON in a text in JSON in a text...: read this deep.
_NESTED = 5
# How much of a request or a reply is kept to be read; a larger one is logged
# by its size.
CAPTURE_LIMIT = 1024 * 1024
# The arguments, or the result, of one entry; more is cut, once scrubbed.
CONTENT_LIMIT = 32 * 1024
# One session's log: past the first, entries hold no contents; past the
# second nothing more is written, and the last line says so.
CONTENTS_UNTIL = 48 * 1024 * 1024
LOG_LIMIT = 64 * 1024 * 1024
# A method or tool as named by the agent, fit for a log.
_NAME = re.compile(r"[A-Za-z0-9_./:-]{1,128}")


class UnreadableError(ValueError):
    """What can't be read as MCP messages; the text says why, never what."""


def _plain(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def is_sensitive(name: str, more: Iterable[str] = ()) -> bool:
    """Whether a parameter's name says its value is a secret; `more`: names
    of the user's own, matched anywhere in it."""
    plain = _plain(name)
    if any(part in plain for part in SENSITIVE_PARTS):
        return True
    if any(_plain(part) in plain for part in more):
        return True
    return any(word.lower() in SENSITIVE_WORDS for word in _WORD.findall(name))


class Scrubber:
    """Masks what looks like a secret in a message: values under a sensitive
    name, the values given (`secrets`), and those of a known format."""

    def __init__(self, names: Iterable[str] = (), secrets: Iterable[str] = ()) -> None:
        self.names = tuple(names)
        # Longest first: a secret that holds another is masked whole.
        self.secrets = sorted({s for s in secrets if s}, key=len, reverse=True)

    def sensitive(self, name: str) -> bool:
        return is_sensitive(name, self.names)

    def value(self, value: object, nested: int = 0) -> object:
        """`value`, as json gives it, with every secret found masked."""
        if isinstance(value, str):
            return self.text(value, nested)
        if isinstance(value, list):
            return [self.value(item, nested) for item in value]
        if isinstance(value, dict):
            return self._pairs(list(value.items()), nested)
        return value

    def _pairs(self, pairs: list, nested: int) -> dict:
        # {"name": "password", "value": ...}: the name is beside the value.
        named = any(
            isinstance(value, str)
            and str(key).lower() in ("name", "key")
            and self.sensitive(value)
            for key, value in pairs
        )
        masked = {}  # type: dict[str, object]
        for key, value in pairs:
            if self.sensitive(str(key)) or (named and str(key).lower() == "value"):
                masked[self._known(str(key))] = MASK
            else:
                masked[self._known(str(key))] = self.value(value, nested)
        return masked

    def text(self, text: str, nested: int = 0) -> str:
        if nested < _NESTED and text.lstrip()[:1] in ("{", "["):
            try:
                inner = json.loads(text)
            except (ValueError, RecursionError):
                pass  # not JSON after all, or cut: a text like any other
            else:
                return json.dumps(self.value(inner, nested + 1))
        return self._named(self._known(text))

    def _known(self, text: str) -> str:
        for secret in self.secrets:
            text = text.replace(secret, MASK)
        for pattern in _FORMATS:
            text = pattern.sub(MASK, text)
        return _URL_LOGIN.sub(MASK + "@", text)

    def _named(self, text: str) -> str:
        """`password=…`, `"token": "…"`, `Cookie: …` in a text."""
        kept = []
        done = 0
        for found in _PAIR.finditer(text):
            if found.start() < done or not self.sensitive(found.group(1)):
                continue
            plain = _plain(found.group(1))
            value = _PAIR_VALUE.match(text, found.end())
            quoted = text[found.end() : found.end() + 1] in ('"', "'")
            if not quoted and ("authorization" in plain or "cookie" in plain):
                value = _LINE.match(text, found.end())  # a header: all of it
            if value is None or value.end() == value.start():
                continue
            kept.append(text[done : found.end()] + MASK)
            done = value.end()
        return "".join(kept) + text[done:]


def _unique(pairs: list) -> dict:
    """An object of a message; a name given twice is refused: the server may
    read the other one."""
    found = dict(pairs)
    if len(found) != len(pairs):
        raise UnreadableError("a name given twice")
    return found


def _messages(data: bytes) -> list:
    """The JSON-RPC messages of a body: one, or a batch."""
    try:
        read = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    except UnreadableError:
        raise
    except (ValueError, RecursionError):
        raise UnreadableError("not JSON") from None
    messages = read if isinstance(read, list) else [read]
    if not messages or not all(isinstance(m, dict) for m in messages):
        raise UnreadableError("not MCP messages")
    return messages


def _dechunked(data: bytes) -> bytes:
    """The body of a chunked reply, as far as it came."""
    body = []
    while True:
        line, sep, rest = data.partition(b"\r\n")
        try:
            size = int(line.split(b";", 1)[0], 16)
        except ValueError:
            break
        if not sep or size <= 0:
            break
        body.append(rest[:size])
        data = rest[size + 2 :]
    return b"".join(body)


def _decoded(data: bytes, encoding: str) -> bytes:
    if encoding in ("", "identity"):
        return data
    if encoding not in ("gzip", "x-gzip", "deflate"):
        raise UnreadableError("compressed in a way agbox doesn't read")
    try:
        # +32: gzip's header or zlib's, whichever is there.
        reader = zlib.decompressobj(zlib.MAX_WBITS + 32)
        read = reader.decompress(data, CAPTURE_LIMIT)
    except zlib.error:
        raise UnreadableError("badly compressed") from None
    if reader.unconsumed_tail:
        raise UnreadableError("too large")
    return read


def _events(data: bytes) -> list:
    """The messages of an event stream: each event's data is one, or a batch."""
    text = data.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    found = []
    for event in text.split("\n\n"):
        lines = [
            line[len("data:") :].lstrip(" ")
            for line in event.split("\n")
            if line.startswith("data:")
        ]
        if any(lines):
            found += _messages("\n".join(lines).encode("utf-8", "replace"))
    return found


def _cut(value: object) -> object:
    """A scrubbed value as logged: whole, or the start of its JSON."""
    text = json.dumps(value)
    if len(text) <= CONTENT_LIMIT:
        return value
    return {"cut": text[:CONTENT_LIMIT], "length": len(text)}


class Call:
    """One HTTP request to a server's MCP endpoint, as it passes. Nothing is
    read before it is over: the agent never waits for the log."""

    def __init__(self, log: Log, server: str, http: str) -> None:
        self.log = log
        self.server = server
        self.http = http
        self.at = time.time()
        self.began = time.monotonic()
        self.status = 0
        self.fields = {}  # type: dict[str, str]
        self.sent = 0
        self.received = 0
        self.body = bytearray()
        self.answer = bytearray()

    def request(self, data: bytes) -> None:
        self.sent += len(data)
        self._keep(self.body, data, self.sent)

    def head(self, lines: list[bytes]) -> None:
        """The reply's status line and headers."""
        parts = lines[0].split(b" ", 2)
        if len(parts) > 1 and parts[1].isdigit():
            self.status = int(parts[1])
        for line in lines[1:]:
            name, _, value = line.decode("latin-1").partition(":")
            self.fields[name.strip().lower()] = value.strip().lower()

    def response(self, data: bytes) -> None:
        self.received += len(data)
        self._keep(self.answer, data, self.received)

    def _keep(self, kept: bytearray, data: bytes, total: int) -> None:
        # GET opens the stream of a server's own messages, for as long as the
        # session: no call's, so it isn't read.
        if self.http == "POST" and total <= CAPTURE_LIMIT:
            kept += data

    def finish(self) -> None:
        try:
            entries = self._entries()
        except Exception:  # a log must never be what fails
            entries = [dict(self._base(), note="agbox could not read this call")]
        self.log.write(entries)

    def _base(self) -> dict:
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(self.at))
        return {
            "time": f"{stamp}.{int(self.at % 1 * 1000):03d}Z",
            "server": self.server,
            "http": self.http,
            "status": self.status,
            "ms": int((time.monotonic() - self.began) * 1000),
            "sent": self.sent,
            "received": self.received,
        }

    def _entries(self) -> list:
        base = self._base()
        notes = [] if self.status else ["no answer from the server"]
        if self.http != "POST":
            return [self._noted(base, notes)]
        try:
            if self.sent > CAPTURE_LIMIT:
                raise UnreadableError("too large")
            messages = _messages(bytes(self.body))
        except UnreadableError as error:
            return [self._noted(base, [*notes, f"request not read: {error}"])]
        replies = {}
        if any("id" in m and "method" in m for m in messages) and self.received:
            try:
                replies = {
                    json.dumps(m["id"]): m
                    for m in self._replies()
                    if "id" in m and ("result" in m or "error" in m)
                }
            except UnreadableError as error:
                notes.append(f"reply not read: {error}")
        return [self._noted(self._entry(base, m, replies), notes) for m in messages]

    def _replies(self) -> list:
        if self.received > CAPTURE_LIMIT:
            raise UnreadableError("too large")
        data = bytes(self.answer)
        if "chunked" in self.fields.get("transfer-encoding", ""):
            data = _dechunked(data)
        data = _decoded(data, self.fields.get("content-encoding", ""))
        if self.fields.get("content-type", "").startswith("text/event-stream"):
            return _events(data)
        return _messages(data)

    def _entry(self, base: dict, message: dict, replies: dict) -> dict:
        entry = dict(base)
        method = message.get("method")
        # Without a method it is the agent's answer to the server's question.
        entry["method"] = self._name(method) if "method" in message else "(answer)"
        params = message.get("params")
        if method == "tools/call":
            given = params if isinstance(params, dict) else {}
            entry["tool"] = self._name(given.get("name"))
            params = given.get("arguments")
        elif "method" not in message:
            params = message.get("result", message.get("error"))
        reply = replies.get(json.dumps(message.get("id")))
        result = None
        if reply is not None:
            result = reply.get("result", reply.get("error"))
            entry["failed"] = "error" in reply or (
                isinstance(result, dict) and result.get("isError") is True
            )
        if self.log.level == FULL:
            scrub = self.log.scrubber.value
            if params is not None:
                entry["arguments"] = _cut(scrub(params))
            if reply is not None:
                entry["result"] = _cut(scrub(result))
        return entry

    def _name(self, name: object) -> str:
        if isinstance(name, str) and _NAME.fullmatch(name):
            return self.log.scrubber.text(name)
        return "(not a usual name)"

    @staticmethod
    def _noted(entry: dict, notes: list) -> dict:
        return dict(entry, note="; ".join(notes)) if notes else entry


class LogFile:
    """A session's log file, opened by the entrypoint and appended to, a JSON
    object a line, up to LOG_LIMIT. Also the proxy's log of what is sent out
    (sandbox_proxy.Egress)."""

    def __init__(self, descriptor: int) -> None:
        self.descriptor = descriptor
        self.lock = threading.Lock()
        self.written = 0
        # Entries that could not be written: the next that can says how many.
        self.missed = 0
        self.cut_short = False
        self.full = False

    def trimmed(self, entry: dict) -> dict:
        """The entry as written, once the log has grown."""
        return entry

    def write(self, entries: list) -> None:
        """Append the entries; one that can't be is counted, and what is
        logged goes on."""
        with self.lock:
            for entry in entries:
                if self.full:
                    return
                entry = self.trimmed(entry)
                if self.missed:
                    entry["missed"] = self.missed
                if self.written > LOG_LIMIT:
                    self.full = True
                    entry = {
                        "time": entry["time"],
                        "note": "the log is full: nothing later in this session "
                        "is logged",
                    }
                self._append(entry)

    def _append(self, entry: dict) -> None:
        line = json.dumps(entry).encode("ascii") + b"\n"
        if self.cut_short:  # end the line a failed write left unfinished
            line = b"\n" + line
        done = 0
        try:
            while done < len(line):
                done += os.write(self.descriptor, line[done:])
        except OSError:
            self.cut_short = self.cut_short or done > 0
            self.missed += 1
        else:
            self.cut_short = False
            self.missed = 0
        self.written += done


class Log(LogFile):
    """The session's log of MCP calls."""

    def __init__(self, descriptor: int, level: str, scrubber: Scrubber) -> None:
        super().__init__(descriptor)
        self.level = level
        self.scrubber = scrubber

    def call(self, server: str, http: str) -> Call:
        return Call(self, server, http)

    def trimmed(self, entry: dict) -> dict:
        if self.written > CONTENTS_UNTIL and (
            entry.pop("arguments", None) is not None
            or entry.pop("result", None) is not None
        ):
            entry.pop("result", None)
            entry["contents"] = "left out: this session's log is large"
        return entry


# What takes a copy of the bytes that pass: Call.request, Call.response.
Tap = Callable[[bytes], None]
