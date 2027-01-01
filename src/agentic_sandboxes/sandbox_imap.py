# SPDX-License-Identifier: GPL-3.0-or-later
"""security.inject for a mailbox (imaps://), in the sandbox's proxy: the login
gets its secrets, and nothing but reading goes through.

IMAP is spoken on both sides: each command of the client is read whole and
taken apart, and only the few listed here are written anew for the server, one
at a time. So a secret goes into the login alone, and no second command hides
in another. Folders are opened with EXAMINE, where a server changes nothing.
What the server says passes as it comes, secrets starred out, but for its
capabilities: only those are left that the client can use here.

Installed beside the proxy as agbox_imap.py. Standard library only; it runs on
whatever Python the image has (3.7 or later).
"""

from __future__ import annotations

import base64
import re
from collections.abc import Callable, Iterable
from typing import Any

try:
    from . import sandbox_inject as inject
except ImportError:  # in the sandbox: a script, with the modules beside it
    import agbox_inject as inject  # type: ignore[import-not-found,no-redef]

PORT = 993
# A command, its literals included; and a line of the server's (an envelope
# with many addresses is one line).
COMMAND_LIMIT = 64 * 1024
LINE_LIMIT = 4 * 1024 * 1024
IDLE_SECONDS = 30 * 60
LITERAL = re.compile(rb"~?\{([0-9]{1,18})[+-]?\}$")
COMMAND = re.compile(r"([A-Za-z0-9._-]{1,64}) ((?:[Uu][Ii][Dd] )?[A-Za-z]+)(?: (.+))?")
STRING = re.compile(r'"((?:[^"\\]|\\["\\])*)"|([^\s(){"\\]+)')
CAPABILITIES = {"IMAP4REV1", "UNSELECT", "CHILDREN", "ESEARCH", "X-GM-EXT-1"}
CAPABILITY = re.compile(
    rb"(\S+ (?:(?:OK|NO|BAD|PREAUTH) \[)?CAPABILITY)((?: [^\s\]]+)*)", re.I
)
# What goes on as the client wrote it; the two that read are `methods`.
PLAIN = ("CAPABILITY", "NOOP", "CHECK", "CLOSE", "UNSELECT", "LOGOUT")
READING = ("SEARCH", "FETCH")


class Mailbox:
    """A host of security.inject's imaps:// rules: what logs in there, and
    what the client may do and open (no folders: every one)."""

    def __init__(
        self,
        host: str,
        fields: dict[str, inject.Secret],
        methods: Iterable[str],
        folders: Iterable[str],
    ) -> None:
        self.host = host
        self.user = fields.get("user")
        self.password = fields["password"]
        self.secrets = tuple(fields.values())
        self.methods = tuple(methods)
        self.folders = tuple(encoded(folder) for folder in folders)

    def opens(self, folder: str) -> bool:
        return not self.folders or _same(folder) in map(_same, self.folders)


def _same(folder: str) -> str:
    return "INBOX" if folder.upper() == "INBOX" else folder


def encoded(folder: str) -> str:
    """A folder's name as IMAP writes it (RFC 3501's modified UTF-7)."""

    def shifted(found: re.Match[str]) -> str:
        text = base64.b64encode(found[0].encode("utf-16-be")).decode("ascii")
        return "&" + text.rstrip("=").replace("/", ",") + "-"

    return re.sub(r"[^ -~]+", shifted, folder.replace("&", "&-"))


def quoted(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def strings(text: str, count: int) -> tuple[list[str], str]:
    """The `count` strings `text` starts with, and what follows them;
    ValueError when there are fewer."""
    found = []
    for _ in range(count):
        each = STRING.match(text)
        if each is None or text[each.end() : each.end() + 1] not in ("", " "):
            raise ValueError("not what this command takes")
        plain = each[2]
        found.append(re.sub(r"\\(.)", r"\1", each[1]) if plain is None else plain)
        text = text[each.end() + 1 :]
    return found, text


class Lines:
    """One side's bytes, by lines and lengths."""

    def __init__(self, sock: Any, limit: int) -> None:
        self.sock, self.limit, self.data = sock, limit, b""

    def more(self) -> None:
        chunk = self.sock.recv(65536)
        if not chunk:
            raise OSError("closed")
        self.data += chunk

    def line(self) -> bytes:
        while b"\r\n" not in self.data:
            if len(self.data) > self.limit:
                raise OSError("a line is too long")
            self.more()
        line, _, self.data = self.data.partition(b"\r\n")
        return line

    def some(self, size: int) -> bytes:
        """Up to `size` of the next bytes."""
        if not self.data:
            self.more()
        data, self.data = self.data[:size], self.data[size:]
        return data


class Session:
    """One connection of the client's to a mailbox. `refused` is told what
    was, for the log."""

    def __init__(
        self,
        client: Any,
        server: Any,
        box: Mailbox,
        refused: Callable[[str], None] = lambda what: None,
    ) -> None:
        self.client, self.server, self.box = client, server, box
        self.refused = refused
        self.commands = Lines(client, COMMAND_LIMIT)
        self.answers = Lines(server, LINE_LIMIT)
        self.masker = inject.Masker(box.secrets)
        self.open = False
        self.tag = "*"

    def run(self) -> None:
        for sock in (self.client, self.server):
            sock.settimeout(IDLE_SECONDS)
        greeting = self.answers.line()
        if not re.match(rb"\* OK\b", greeting, re.I):
            raise OSError("the server doesn't greet as one to log in to")
        self.say(capable(greeting) + b"\r\n")
        while True:
            verb = ""
            self.tag = tag = "*"
            try:
                text = self.command()
                found = COMMAND.fullmatch(text)
                if found is None:
                    raise ValueError("not a command")
                tag, verb, rest = found[1], found[2].upper(), found[3] or ""
                self.obey(tag, verb, rest)
            except ValueError as error:
                tag = self.tag
                self.say(f"{tag} BAD agbox: {error}\r\n".encode("ascii", "replace"))
            if verb == "LOGOUT":
                return

    def say(self, data: bytes) -> None:
        self.client.sendall(self.masker.feed(data))

    def command(self) -> str:
        """The client's next command as one line: what it sent as a literal is
        in quotes. ValueError when it is no plain text."""
        whole, line = b"", self.commands.line()
        named = re.match(rb"[A-Za-z0-9._-]{1,64}(?= )", line)
        if named is not None:  # so that a refusal reaches whoever waits for it
            self.tag = named[0].decode("ascii")
        while True:
            literal = LITERAL.search(line)
            if literal is None:
                break
            size = int(literal[1])
            if len(whole) + size > COMMAND_LIMIT:
                raise OSError("a command is too long")
            if line[-2:-1] not in b"+-":
                self.client.sendall(b"+ go on\r\n")
            data = b""
            while len(data) < size:
                data += self.commands.some(size - len(data))
            text = data.decode("latin-1")
            whole += line[: literal.start()] + quoted(text).encode("latin-1")
            line = self.commands.line()
        whole += line
        if re.search(rb"[^ -~]", whole) or whole.endswith(b" "):
            raise ValueError("only printable ASCII goes through here")
        return whole.decode("ascii")

    def obey(self, tag: str, verb: str, rest: str) -> None:
        reading = verb[4:] if verb.startswith("UID ") else verb
        if verb == "LOGIN":
            self.login(tag, rest)
        elif verb in PLAIN and not rest:
            self.send(tag, verb)
        elif reading in READING and reading in self.box.methods and rest:
            self.send(tag, f"{verb} {rest}")
        elif verb in ("SELECT", "EXAMINE", "STATUS"):
            [folder], items = strings(rest, 1)
            if verb == "STATUS":
                if not re.fullmatch(r"\([A-Za-z0-9 -]+\)", items):
                    raise ValueError("STATUS takes a folder and what to tell")
            elif items:
                raise ValueError("a folder is opened without options")
            if not self.box.opens(folder):
                self.refuse(tag, verb, "security.limits doesn't list this folder")
                return
            verb = "STATUS" if verb == "STATUS" else "EXAMINE"
            self.send(tag, f"{verb} {quoted(folder)}{items and ' ' + items}")
        elif verb in ("LIST", "LSUB"):
            [above, pattern], more = strings(rest, 2)
            if more:
                raise ValueError("LIST takes two names here")
            if self.box.folders and self.open:
                self.list(tag, verb, above + pattern)
            else:
                self.send(tag, f"{verb} {quoted(above)} {quoted(pattern)}")
        elif verb == "AUTHENTICATE":
            self.refuse(tag, verb, "log in with LOGIN, where the placeholder goes")
        else:
            self.refuse(tag, verb, "this mailbox is opened for reading alone")

    def login(self, tag: str, rest: str) -> None:
        [user, password], more = strings(rest, 2)
        if more or self.open:
            raise ValueError("one LOGIN, with a user and a password")
        if self.box.user is not None:
            user = self.box.user.replaces(user) or ""
        secret = self.box.password.replaces(password)
        if not user or secret is None:
            # No other account: that would be a way out for what it reads.
            self.refuse(tag, "LOGIN", "only with the placeholder of security.inject")
            return
        self.open = self.send(tag, f"LOGIN {quoted(user)} {quoted(secret)}")

    def refuse(self, tag: str, verb: str, why: str) -> None:
        self.refused(verb)
        self.say(f"{tag} NO agbox refused this {verb}: {why}\r\n".encode("ascii"))

    def list(self, tag: str, verb: str, pattern: str) -> None:
        """Answered here: the other folders' names are not the client's."""
        parts = {"*": ".*", "%": "[^/]*"}
        wanted = "".join(parts.get(c, re.escape(c)) for c in pattern)
        if not pattern:
            self.say(f'* {verb} (\\Noselect) "/" ""\r\n'.encode("ascii"))
        for folder in self.box.folders:
            if re.fullmatch(wanted, folder) or _same(pattern) == _same(folder):
                line = f'* {verb} () "/" {quoted(folder)}\r\n'
                self.say(line.encode("ascii"))
        self.say(f"{tag} OK done\r\n".encode("ascii"))

    def send(self, tag: str, text: str) -> bool:
        """Have the server do it, and pass on what it says until it is done;
        whether it did."""
        self.server.sendall(f"{tag} {text}\r\n".encode("ascii"))
        begins, done = True, tag.encode("ascii") + b" "
        while True:
            line = self.answers.line()
            if begins:
                if line.startswith(b"+"):
                    raise OSError("the server waits for more")
                line = capable(line)
            literal = LITERAL.search(line)
            self.say(line + b"\r\n")
            if literal is not None:
                left = int(literal[1])
                while left:
                    data = self.answers.some(left)
                    left -= len(data)
                    self.say(data)
            elif begins and line.startswith(done):
                return line[len(done) :][:2].upper() == b"OK"
            begins = literal is None


def capable(line: bytes) -> bytes:
    """A line of the server's, with the capabilities that work here."""
    found = CAPABILITY.match(line)
    if found is None:
        return line
    names = [n for n in found[2].split() if n.decode("latin-1").upper() in CAPABILITIES]
    return b" ".join([found[1], *names]) + line[found.end() :]
