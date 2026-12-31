# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared test helpers: files, folders with agbox settings, a scripted UI."""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from agentic_sandboxes import config as cfg


def touch(root: Path, rel: str, text: str = "x") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def project(tmp_path: Path, name: str = "project") -> Path:
    """A folder with fresh agbox.yaml for Claude, with every setting in it
    (your own ones too, as a folder without agbox.local.yaml has them)."""
    root = (tmp_path / name).resolve()
    root.mkdir()
    cfg.create(root, "claude", shared=False)
    return root


def commit(root: Path, message: str = "files") -> Path:
    """Commit everything in `root`, making it a repository first if it isn't
    one: the sandbox clones it, and hides what its commit holds."""
    if not (root / ".git").exists():
        subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    for args in (["add", "-A"], ["commit", "-q", "--allow-empty", "-m", message]):
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-C",
                str(root),
                *args,
            ],
            check=True,
            capture_output=True,
        )
    return root


def edit_config(root: Path, old: str, new: str) -> None:
    path = root / cfg.CONFIG_NAME
    text = path.read_text()
    assert old in text, old
    path.write_text(text.replace(old, new))


SAIL_COMPOSE = """
services:
  app:
    build: {context: ./docker/8.4}
    image: sail-8.4/app
    volumes: ['.:/var/www/html']
    networks: [sail]
  mysql:
    image: 'mysql/mysql-server:8.0'
    volumes:
      - ./vendor/laravel/sail/mysql/init.sh:/docker-entrypoint-initdb.d/x.sh
    networks: [sail]
  mailpit:
    image: axllent/mailpit
    networks: [sail]
networks:
  sail: {driver: bridge}
"""


class ScriptedUI:
    """Answers the wizard's questions from a list, in order, and records them.

    An answer of None takes the default; a callable gets the options."""

    color = False

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.asked: list[tuple[str, Any]] = []
        self.steps: list[str] = []
        self.summary: Sequence[str] = []
        self.lines: list[str] = []  # what it wrote and noted

    def _next(self, kind: str, prompt: Any) -> Any:
        self.asked.append((kind, prompt))
        answer = self.answers.pop(0)
        return answer(prompt) if callable(answer) else answer

    def select(self, options: Sequence[str], default: int = 0) -> int:
        answer = self._next("select", options)
        return default if answer is None else int(answer)

    def checkbox(
        self,
        options: Sequence[str],
        checked: Sequence[bool],
        need_one: bool = False,
        look: Callable[[int], None] | None = None,
    ) -> list[int]:
        self.look = look
        answer = self._next("checkbox", (options, checked))
        return [i for i, c in enumerate(checked) if c] if answer is None else answer

    def text(self, prompt: str, default: str = "") -> str:
        answer = self._next("text", prompt)
        return default if answer is None else str(answer)

    def confirm(self, prompt: str, default: bool = True) -> bool:
        answer = self._next("confirm", prompt)
        return default if answer is None else bool(answer)

    def step(self, number: int, total: int, title: str, hint: str = "") -> None:
        self.steps.append(title)

    def banner(self) -> None:
        pass

    def write(self, text: str = "") -> None:
        self.lines.append(text)

    def note(self, text: str) -> None:
        self.lines.append(text)

    def done(self, text: str) -> None:
        pass

    def box(self, title: str, lines: Sequence[str]) -> None:
        self.summary = lines

    def bold(self, text: str) -> str:
        return text

    def accent(self, text: str) -> str:
        return text


def public_key(seed: bytes, comment: str = "") -> str:
    """A well-formed, made-up ed25519 public key line: nobody's key."""
    import base64

    def string(data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + data

    blob = string(b"ssh-ed25519") + string(seed * 32)
    line = "ssh-ed25519 " + base64.b64encode(blob).decode()
    return f"{line} {comment}" if comment else line
