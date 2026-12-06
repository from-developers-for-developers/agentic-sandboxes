# SPDX-License-Identifier: GPL-3.0-or-later
"""The questions `agbox init` asks in a terminal.

Everything it proposes comes from detect.py; the answers become agbox.yaml.
The wizard talks to a `UI` (tui.Terminal, or a scripted stand-in in tests);
asking changes nothing, and `write` turns the answers into files.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from . import detect
from .agents import AGENTS
from .config import DEFAULT_HIDDEN, OVERRIDE_NAME
from .docker import DEFAULT_IMAGE

# The services step's choices, in the order shown.
PICK_SERVICES, WHOLE_NETWORK, NO_SERVICES = range(3)
# How many found files a hidden-file choice names.
FOUND_SHOWN = 3


class UI(Protocol):
    """What the wizard needs from a terminal."""

    def banner(self) -> None: ...
    def write(self, text: str = "") -> None: ...
    def step(self, number: int, total: int, title: str, hint: str = "") -> None: ...
    def note(self, text: str) -> None: ...
    def done(self, text: str) -> None: ...
    def box(self, title: str, lines: Sequence[str]) -> None: ...
    def bold(self, text: str) -> str: ...
    def select(self, options: Sequence[str], default: int = 0) -> int: ...
    def checkbox(
        self, options: Sequence[str], checked: Sequence[bool], need_one: bool = False
    ) -> list[int]: ...
    def text(self, prompt: str, default: str = "") -> str: ...
    def confirm(self, prompt: str, default: bool = True) -> bool: ...


@dataclass(frozen=True)
class Context:
    """What every step may look at."""

    root: Path  # the folder, or your home folder for global settings
    compose: detect.Compose | None
    preselect: str | None
    is_global: bool


Step = Callable[[UI, int, int, "Answers", Context], None]


@dataclass
class Answers:
    agents: list[str]
    image: str | None = None
    services: list[str] = field(default_factory=list)
    network: str | None = None
    hidden: list[str] = field(default_factory=list)
    git_identity: dict[str, str] = field(default_factory=dict)
    outbound: str = "strict"
    gitignore: bool = False

    def summary(self, uses_git: bool) -> list[str]:
        lines = [
            f"agents     {', '.join(AGENTS[a].title for a in self.agents)}",
            f"base       {self.image or 'agbox default (' + DEFAULT_IMAGE + ')'}",
        ]
        if self.network:
            lines.append(f"reaches    the whole network `{self.network}`")
        else:
            lines.append(
                "reaches    "
                f"{', '.join(self.services) if self.services else 'no services'}"
            )
        lines.append(
            f"hidden     {', '.join(self.hidden) if self.hidden else 'nothing'}"
        )
        if uses_git:
            who = self.git_identity
            lines.append(
                "commits as "
                + (
                    _who(who.get("name", ""), who.get("email", ""))
                    if who
                    else "you (from git)"
                )
            )
        lines.append(
            "internet   "
            + (
                "strict: Claude, git hosts, package registries"
                if self.outbound == "strict"
                else "open: everywhere"
            )
        )
        return lines


def run(
    root: Path, ui: UI, preselect: str | None = None, global_: bool = False
) -> Answers | None:
    """Ask everything; None when the user chose not to write the result.
    global_: your default settings, for no folder in particular."""
    has_git = shutil.which("git") is not None
    in_repo = (
        not global_
        and has_git
        and _git(root, "rev-parse", "--is-inside-work-tree") == "true"
    )
    compose = None if global_ else detect.compose(root)
    steps: list[Step] = []
    if has_git:
        steps.append(_identity)
    steps += [_agents, _base]
    if compose and compose.services:
        steps.append(_services)
    steps += [_internet, _hidden]
    if in_repo:
        steps.append(_gitignore)

    ui.banner()
    if global_:
        ui.write(
            f"   Setting up {ui.bold('your global sandbox')}: for every folder "
            "without its own agbox.yaml"
        )
    else:
        ui.write(f"   Setting up a sandbox for {ui.bold(str(root))}")
    answers = Answers(agents=[])
    # Global: no folder to look at; agents are recognized by their home files.
    context = Context(
        root=Path.home() if global_ else root,
        compose=compose,
        preselect=preselect,
        is_global=global_,
    )
    for number, step in enumerate(steps, 1):
        step(ui, number, len(steps), answers, context)

    ui.box("your sandbox", answers.summary(has_git))
    if not ui.confirm("Write agbox.yaml with these settings?", True):
        return None
    return answers


# ---- the steps


def _who(name: str, email: str) -> str:
    """`Name <email>`, or whichever of the two is set."""
    if name and email:
        return f"{name} <{email}>"
    return name or f"<{email}>"


def _identity(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    root = context.root
    name = _git(root, "config", "user.name") or ""
    email = _git(root, "config", "user.email") or ""
    ui.step(
        number,
        total,
        "Git identity",
        "The name and email on the commits the agent makes.",
    )
    if name or email:
        options = [f"Mine: {_who(name, email)}  read from git at every start"]
    else:
        options = ["From git at every start  none is set yet; commits need one"]
    options.append("Custom  a name and email just for the agent's commits")
    if ui.select(options, 0) == len(options) - 1:
        custom_name = ui.text("Name", f"{name} (agent)" if name else "Agent")
        custom_email = ui.text("Email", email or "")
        answers.git_identity = {
            k: v for k, v in (("name", custom_name), ("email", custom_email)) if v
        }
        ui.note("Kept in agbox.yaml; if you commit that file, others see it too.")


def _agents(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    root = context.root
    found = detect.agents(root)
    if context.is_global:
        found = {name: [f"~/{m}" for m in markers] for name, markers in found.items()}
    ui.step(
        number,
        total,
        "Agents",
        "Which agents get a sandbox here. The first one starts by default.",
    )
    names = list(AGENTS)
    labels = []
    for name in names:
        markers = found.get(name) or []
        labels.append(
            AGENTS[name].title + (f"  found {', '.join(markers)}" if markers else "")
        )
    wanted = context.preselect
    checked = [
        name == wanted or (not wanted and bool(found.get(name))) for name in names
    ]
    if not any(checked):
        checked[0] = True
    answers.agents = [names[i] for i in ui.checkbox(labels, checked, need_one=True)]
    others = {} if context.is_global else detect.other_agents(root)
    if others:
        listed = ", ".join(f"{title} ({', '.join(m)})" for title, m in others.items())
        ui.note(f"Also found signs of {listed}: not supported yet.")


def _base(ui: UI, number: int, total: int, answers: Answers, context: Context) -> None:
    compose = context.compose
    ui.step(
        number,
        total,
        "Base image",
        "What the sandbox is built on: its tools are what the agent can run\n"
        "(e.g. your app's image, so it can run your tests).",
    )
    options: list[str] = []
    values: list[str | None] = []
    app = compose.app() if compose else None
    default = 0
    for service in compose.services if compose else []:
        if service.image or service.built:
            if service is app:
                default = len(options)
            options.append(
                f"service:{service.name}  {service.describe()}"
                + ("  · your app" if service is app else "")
            )
            values.append(f"service:{service.name}")
    options.append("Custom  an image name or a Dockerfile path")
    values.append("custom")
    options.append(f"agbox default  {DEFAULT_IMAGE} with the agent's CLI")
    values.append(None)
    if not app:
        default = len(options) - 1
    choice = values[ui.select(options, default)]
    if choice == "custom":
        while True:
            choice = ui.text(
                "Image or Dockerfile (e.g. python:3.12-slim, ./docker/Dockerfile)"
            )
            if choice:
                break
    answers.image = choice


def _services(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    compose = context.compose
    ui.step(
        number,
        total,
        "Services",
        "What the sandbox may reach in your compose stack, by name (e.g. `mysql`).\n"
        "Everything else in the stack stays out of reach.",
    )
    assert compose is not None  # the step runs only when compose has services
    networks = compose.networks
    how = ui.select(
        [
            "Only the services I pick  recommended",
            "The whole network  every container on "
            f"{'`' + networks[0] + '`' if len(networks) == 1 else 'it'}",
            "None",
        ],
        0,
    )
    if how == NO_SERVICES:
        return
    if how == WHOLE_NETWORK:
        answers.network = (
            networks[0] if len(networks) == 1 else networks[ui.select(networks, 0)]
        )
        ui.note(
            "Every container on it is reachable, including any that can read your "
            "hidden files."
        )
        return
    if any(s.sees_folder for s in compose.services):
        ui.note(
            "⚠ mounts this folder: it can read what is hidden from the agent, and so "
            "could the agent through it."
        )
    labels, checked = [], []
    for service in compose.services:
        label = f"{service.name}  {service.describe()}"
        if service.sees_folder:
            label += "  ⚠ mounts this folder"
        labels.append(label)
        checked.append(service.is_data)
    answers.services = [compose.services[i].name for i in ui.checkbox(labels, checked)]


def _internet(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    ui.step(
        number,
        total,
        "Internet",
        "Where the agent may connect. Strict: only domains on your list (Claude, git\n"
        "hosts, package registries; `agbox allow DOMAIN` adds more, at once). Open: "
        "the\n"
        "agent can read any page, and send what it sees anywhere. Services and web\n"
        "search work either way.",
    )
    choice = ui.select(
        ["Strict  only listed domains  recommended", "Open  the whole internet"], 0
    )
    answers.outbound = "open" if choice == 1 else "strict"


def _hidden(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    root = context.root
    if context.is_global:
        ui.step(
            number,
            total,
            "Hidden files",
            "In whichever folder you start it: matching files look empty to the "
            "agent,\n"
            "matching folders look empty. Add your own patterns after.",
        )
        candidates = [detect.Secret(p, "default", []) for p in DEFAULT_HIDDEN]
    else:
        ui.step(
            number,
            total,
            "Hidden files",
            "Hidden files look empty to the agent; hidden folders look empty.\n"
            "Checked by what was found here; add your own patterns after.",
        )
        candidates = detect.secrets(root)
    labels = []
    for secret in candidates:
        found = ""
        if secret.found and secret.found != [secret.pattern.lstrip("/").rstrip("/")]:
            shown = secret.found[:FOUND_SHOWN]
            if len(secret.found) > FOUND_SHOWN:
                shown.append("…")
            found = f"  found {', '.join(shown)}"
        labels.append(f"{secret.pattern}  {secret.reason}{found}")
    chosen = ui.checkbox(labels, [s.checked for s in candidates])
    hidden = [candidates[i].pattern for i in chosen]
    extra = ui.text(
        "More patterns, comma-separated (e.g. storage/app/private/, *.p8)", ""
    )
    for pattern in (p.strip() for p in extra.split(",")):
        if pattern and pattern not in hidden:
            hidden.append(pattern)
    answers.hidden = hidden


def _gitignore(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    root = context.root
    ui.step(
        number,
        total,
        ".gitignore",
        f"agbox.yaml is meant to be committed; {OVERRIDE_NAME} holds personal\n"
        "additions and should stay out of git.",
    )
    if _git(root, "check-ignore", "-q", OVERRIDE_NAME, ok_codes=(0,)) is not None:
        ui.done(f"{OVERRIDE_NAME} is already ignored")
        return
    answers.gitignore = ui.confirm(f"Add {OVERRIDE_NAME} to .gitignore?", True)


def write(root: Path, answers: Answers) -> None:
    """agbox.yaml from the answers, and the .gitignore line if wanted."""
    from . import config

    config.create(
        root,
        answers.agents,
        image=answers.image,
        services=answers.services,
        network=answers.network,
        hidden=answers.hidden,
        git_identity=answers.git_identity,
        outbound=answers.outbound,
    )
    if answers.gitignore:
        add_to_gitignore(root)


def add_to_gitignore(root: Path) -> None:
    path = root / ".gitignore"
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    if text and not text.endswith("\n"):
        text += "\n"
    path.write_text(
        text
        + ("\n" if text else "")
        + f"# agbox: personal sandbox additions\n{OVERRIDE_NAME}\n",
        encoding="utf-8",
    )


def _git(root: Path, *args: str, ok_codes: tuple[int, ...] = (0,)) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args], capture_output=True, text=True
        )
    except OSError:
        return None
    return result.stdout.strip() if result.returncode in ok_codes else None
