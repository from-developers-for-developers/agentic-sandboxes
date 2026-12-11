# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import random

from agentic_sandboxes.tokenswap import CONTEXT, Rule, Swapper

PLACEHOLDER = b"sk-ant-oat01-test-placeholder"
# Plainly fake: made up here, never a real token.
SECRET = b"F" * 95
TOKEN = b"sk-ant-oat01-" + SECRET


def swapper() -> Swapper:
    return Swapper([Rule(b"sk-ant-", PLACEHOLDER)])


def run(pieces: list[bytes]) -> tuple[bytes, int]:
    s = swapper()
    out = b""
    for piece in pieces:
        got = s.feed(piece)
        # Nothing is held back: every piece comes out at once, whole.
        assert len(got) == len(piece)
        out += got
    return out + s.finish(), s.swapped


def test_a_token_becomes_the_placeholder_of_the_same_length() -> None:
    out, swapped = run([b'{"token":"' + TOKEN + b'"}'])
    assert out == b'{"token":"' + (PLACEHOLDER + b"-" * 200)[: len(TOKEN)] + b'"}'
    assert swapped == 1


def test_every_split_of_the_stream_gives_the_same_result() -> None:
    stream = b"a " + TOKEN + b" b sk-ant-x c " + TOKEN + b" end sk-ant-"
    whole, count = run([stream])
    assert count == 3
    assert SECRET[:5] not in whole
    for i in range(len(stream) + 1):
        for j in range(i, len(stream) + 1, 5):
            assert run([stream[:i], stream[i:j], stream[j:]]) == (whole, count)


def test_random_pieces_never_let_a_secret_character_through() -> None:
    chooser = random.Random(7)
    stream = (b"x" * 50 + TOKEN + b"\n") * 20
    whole, _ = run([stream])
    for _ in range(300):
        cuts = sorted(chooser.sample(range(1, len(stream)), 12))
        pieces = [
            stream[a:b] for a, b in zip([0, *cuts], [*cuts, len(stream)], strict=True)
        ]
        assert run(pieces)[0] == whole
        assert b"FF" not in whole


def test_a_reply_is_never_waited_for() -> None:
    s = swapper()
    assert s.feed(b"cd projects") == b"cd projects"
    assert s.feed(b"ls tests\n") == b"ls tests\n"
    assert s.feed(b"sk") == b"sk"  # could start a token: passed on all the same


def test_only_the_prefix_can_pass_before_a_split() -> None:
    s = swapper()
    first = s.feed(b"key=sk-ant-")
    rest = s.feed(b"oat01-" + SECRET)
    assert first == b"key=sk-ant-"
    assert SECRET[:2] not in rest
    assert first[4:] + rest == (PLACEHOLDER + b"-" * 200)[: len(TOKEN)]


def test_a_token_longer_than_the_context_is_followed_to_its_end() -> None:
    long_run = b"sk-ant-" + b"G" * (CONTEXT * 3)
    pieces = [long_run[i : i + 100] for i in range(0, len(long_run), 100)]
    out, swapped = run([*pieces, b" after"])
    assert b"G" not in out
    assert out.endswith(b" after")
    assert swapped == 1


def test_the_placeholder_itself_passes_unchanged() -> None:
    once, _ = run([TOKEN])
    assert run([once])[0] == once


def test_without_rules_nothing_changes() -> None:
    s = Swapper([])
    assert s.feed(TOKEN) + s.finish() == TOKEN
