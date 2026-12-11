# SPDX-License-Identifier: GPL-3.0-or-later
"""Swap an app's own login token for agbox's placeholder in a byte stream.

An app that works over SSH (the Claude desktop app) sends its login to the
remote inside its own protocol. agbox's SSH gateway (`agbox enable ssh
--gateway`) passes everything the app sends through a `Swapper` before it
reaches the sandbox: each token is replaced by the agent's placeholder, padded
to the token's length so length-prefixed framing stays intact. The proxy in
the sandbox then adds the token stored on this machine (`agent.login: host`).

Nothing is held back, so a protocol waiting for a reply never stalls on a
byte the swapper kept. A token split across two reads is still caught: the
last bytes already passed on are kept as context, so a match that started in
them goes on in the next read, which gets the rest of the placeholder. What
can pass unchanged is at most a token's fixed prefix (`sk-ant-`), which is no
secret: anything after the prefix is swapped, however short. A run of token
characters that outgrows the context is still followed to its end.

Only the plain form is recognised: a token the app sent encoded (base64,
escaped, another prefix) would pass.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

# Characters of the tokens swapped (base64url).
TOKEN_CHARS = rb"[A-Za-z0-9_-]"
# How much of what was passed on is kept as context: longer than any token.
CONTEXT = 512
_RUN = re.compile(TOKEN_CHARS + b"*")


@dataclass(frozen=True)
class Rule:
    prefix: bytes  # how a token starts, e.g. b"sk-ant-"
    placeholder: bytes  # what it becomes (padded or cut to the token's length)

    def standin(self, length: int) -> bytes:
        return (self.placeholder + b"-" * length)[:length]


class Swapper:
    """Feed it the stream in pieces; what it returns, at once and of the same
    length, is safe to pass on."""

    def __init__(self, rules: Iterable[Rule]) -> None:
        self.rules = tuple(rules)
        # A placeholder begins with its rule's prefix, so a match that began
        # in the context agrees with what was already passed on.
        assert all(r.placeholder.startswith(r.prefix) for r in self.rules)
        self.context = b""  # the last bytes passed on, as passed on
        self.overlong = False  # a token whose start left the context goes on
        self.swapped = 0  # how many tokens were replaced
        alternatives = b"|".join(
            b"(?P<r%d>%s%s+)" % (n, re.escape(r.prefix), TOKEN_CHARS)
            for n, r in enumerate(self.rules)
        )
        self._find = re.compile(alternatives) if self.rules else None

    def feed(self, data: bytes) -> bytes:
        if self._find is None or not data:
            return data
        head = b""
        if self.overlong:
            run = _RUN.match(data)
            length = len(run.group(0)) if run else 0
            head, data = b"-" * length, data[length:]
            self._remember(head)
            if not data:
                return head
            self.overlong = False
        before = len(self.context)
        buffer = self.context + data
        overlong = False

        def replace(match: re.Match[bytes]) -> bytes:
            nonlocal overlong
            rule = self.rules[int(str(match.lastgroup)[1:])]
            token = match.group(0)
            # New, unless it began in the context past its prefix (counted).
            if before - match.start() <= len(rule.prefix) and match.end() > before:
                self.swapped += 1
            if match.end() == len(buffer) and match.start() < len(buffer) - CONTEXT:
                overlong = True
            return rule.standin(len(token))

        result = self._find.sub(replace, buffer)[before:]
        self._remember(result)
        self.overlong = overlong
        return head + result

    def finish(self) -> bytes:
        """At the end of the stream: nothing is ever held back."""
        return b""

    def _remember(self, passed: bytes) -> None:
        self.context = (self.context + passed)[-CONTEXT:]
