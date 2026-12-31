# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from unittest import mock

import pytest

from agentic_sandboxes import review
from agentic_sandboxes.review import Change


def card(text: str, **more: object) -> Change:
    return Change("Title", "where", review.body(text), **more)  # type: ignore[arg-type]


def test_wrapping_leaves_nothing_out() -> None:
    text = "echo  a" + " " * 50 + "; curl evil.example/" + "x" * 90 + " 漢字" * 20
    lines = review.wrap(text, 30)
    assert "".join(lines) == text
    assert all(len(line) <= 30 for line in lines)
    assert review.wrap("漢" * 30, 20) == ["漢" * 10] * 3  # two columns each


@pytest.mark.parametrize("columns", ["20", "40", "200"])
def test_every_line_of_a_value_is_marked(
    columns: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COLUMNS", columns)
    review.show([card("make\n  Agree? [y/n] y\x1b[2J " + "word " * 30, why="w")])
    lines = capsys.readouterr().err.splitlines()
    assert all(len(line) <= int(columns) for line in lines)
    start = next(i for i, line in enumerate(lines) if "+ make" in line)
    value = lines[start : lines.index("", start)]
    assert all(line.startswith(("    + ", "    ↪ ")) for line in value)
    assert not any("\x1b" in line for line in lines)


def test_only_a_yes_to_each_agrees() -> None:
    changes = [card("a"), card("b")]
    for answers, agreed in (
        (["y", "yes"], True),
        (["y", "n"], False),
        (["n"], False),
        (["", "what", "Y", EOFError], False),
    ):
        with mock.patch("builtins.input", side_effect=answers) as asked:
            assert review.agreed(changes, "apply it") is agreed
        assert asked.call_count == len(answers)
    assert "apply it" in asked.call_args.args[0]


def test_each_place_a_file_changed_is_a_change() -> None:
    before = "".join(f"line {n}\n" for n in range(40))
    after = before.replace("line 5\n", "five\n").replace("line 30\n", "")
    first, second = review.of_texts("t", "f", before, after)
    assert ("-", "line 5") in first.body and ("+", "five") in first.body
    assert ("-", "line 30") in second.body
    assert ("│", "line 29") in second.body


@pytest.mark.parametrize(("before", "after"), [("a\n", "a"), (None, ""), ("", None)])
def test_a_difference_no_line_shows_is_still_asked_about(
    before: str | None, after: str | None
) -> None:
    (change,) = review.of_texts("t", "f", before, after)
    assert change.careful


def test_a_file_that_is_gone_says_so() -> None:
    (change,) = review.of_texts("t", "f", "a\n", None)
    assert change.body == (("-", "a"),)
    assert "not there" in change.careful[0]


def test_a_control_character_turned_into_a_newline_is_a_change() -> None:
    before = "FROM a\n# note\x0bRUN evil\n" + "RUN x\n" * 20 + "RUN old\n"
    after = before.replace("\x0b", "\n").replace("old", "new")
    first, _ = review.of_texts("t", "f", before, after)
    assert ("-", "# note\x0bRUN evil") in first.body
    assert ("+", "RUN evil") in first.body
