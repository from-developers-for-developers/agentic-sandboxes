# SPDX-License-Identifier: GPL-3.0-or-later
"""The questions `agbox init` asks in a terminal.

Everything it proposes comes from detect.py; the answers become agbox.yaml,
and your own settings agbox.local.yaml. Run again in a folder with settings,
it starts from them (`current`) and asks only about what you want to change.
The wizard talks to a `UI` (tui.Terminal, or a scripted stand-in in tests);
asking changes nothing, and `write` turns the answers into files.
"""

from __future__ import annotations

import copy
import re
import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from . import detect, gitrepos, rules, spellings, sshkeys
from . import hidden as hiding
from .agents import AGENTS, Agent
from .config import (
    CONFIG_NAME,
    DEFAULT_HIDDEN,
    GLOBAL_SCOPE,
    OVERRIDE_NAME,
    WORKSPACE_ISOLATED,
    WORKSPACE_SHARED,
    Config,
    mcp_auth_names,
    settings_names,
)
from .docker import DEFAULT_IMAGE, Check
from .errors import ConfigError

# The services step's choices, in the order shown.
PICK_SERVICES, WHOLE_NETWORK, NO_SERVICES = range(3)
# How many found files a hidden-file choice names.
FOUND_SHOWN = 3
# The first screen's choices.
USE_THESE, GO_THROUGH, CANCEL = range(3)
# The login step's choices.
LOGIN_HOST, LOGIN_INSIDE = range(2)
# The workspace step's choices.
WORKSPACE_SHARED_CHOICE, WORKSPACE_ISOLATED_CHOICE = range(2)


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
    # The SSH agents here and the keys each holds, looked up once.
    ssh_agents: Sequence[tuple[sshkeys.Agent, Sequence[sshkeys.PublicKey]]] = ()
    # The folder's git remotes, one per repository, SSH hosts resolved.
    remotes: Sequence[gitrepos.Remote] = ()
    # Run again: the settings there are now, each step's proposal.
    current: Answers | None = None


Step = Callable[[UI, int, int, "Answers", Context], None]


@dataclass(frozen=True)
class SshChoice:
    """The SSH key the agent may push with, from your SSH agent: one it holds
    already, a key file to add to it, or a new one to make."""

    label: str
    agent: sshkeys.Agent
    key: sshkeys.PublicKey | None = None  # None: a new key, made when writing
    key_file: Path | None = None  # its private key, to `ssh-add` first
    new_file: Path | None = None  # where a new key file goes (else 1Password)
    for_remote: str = ""  # a new key made for this remote alone


@dataclass(frozen=True)
class GitChoice:
    """How the agent reaches one remote: an SSH key, a token kept on this
    machine, or nothing."""

    remote: gitrepos.Remote
    ssh: SshChoice | None = None
    token: bool = False

    @property
    def shown(self) -> str:
        if self.ssh is not None and self.ssh.key is None:
            return (
                f"SSH key: a new one, {self.ssh.label}; add its public key on the "
                "host (as a deploy key)"
            )
        if self.ssh is not None:
            return f"SSH key {self.ssh.label}"
        if self.token:
            return f"token, kept on this machine (auth `{token_name(self.remote)}`)"
        return "nothing"


def token_name(remote: gitrepos.Remote) -> str:
    """The `auth` name a remote's token gets: its host's first label."""
    host = remote.repo.host if remote.repo else remote.name
    return re.sub(r"[^A-Za-z0-9_-]+", "-", host.split(".")[0]).strip("-") or "token"


@dataclass
class Answers:
    agents: list[str]
    image: str | None = None
    services: list[str] = field(default_factory=list)
    network: str | None = None
    hidden: list[str] = field(default_factory=list)
    git_identity: dict[str, str] = field(default_factory=dict)
    outbound: str = "strict"
    workspace: str = WORKSPACE_SHARED
    gitignore: bool = False
    agent_login: str = "sandbox"
    rules: list[str] = field(default_factory=list)  # files that point to them
    git: list[GitChoice] = field(default_factory=list)
    # What agbox.yaml gets, once the keys are ready (a new key made, a key
    # file added to the agent): see cli/initialization.py.
    auth: dict[str, dict[str, Any]] = field(default_factory=dict)
    access: dict[str, str] = field(default_factory=dict)
    # Run again: what no step asks about, kept as it was (agent.settings,
    # agent.mcp, agent.self_analysis, sandbox.install, sandbox.host_values,
    # sandbox.copy, security.host_access, security.replace), and
    # agbox.local.yaml's agent.mcp and `compose:` as written.
    kept: dict[str, Any] = field(default_factory=dict)
    compose: str | None = None
    local_mcp: dict[str, Any] = field(default_factory=dict)
    # Your own settings (agent.login, auth, git) go to agbox.local.yaml; your
    # global settings, or a folder that keeps them in agbox.yaml, say False.
    # local_mcp goes to agbox.local.yaml either way.
    local: bool = True

    @property
    def has_own(self) -> bool:
        """Whether any of your own settings differs from the default."""
        return bool(
            self.agent_login != "sandbox"
            or self.auth
            or self.access
            or self.git_identity
        )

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
        if uses_git:
            lines.append(
                "workspace  "
                + (
                    "isolated: a clone of its own; only commits come out"
                    if self.workspace == WORKSPACE_ISOLATED
                    else "shared: this folder itself"
                )
            )
        if any(AGENTS[a].credential for a in self.agents):
            lines.append(
                "login      "
                + (
                    "on this machine; the agent can't take it"
                    if self.agent_login == "host"
                    else "in the sandbox"
                )
            )
        for choice in self.git:
            lines.append(f"git        {choice.remote.name} → {choice.shown}")
        if not self.git:
            for remote, name in self.access.items():
                lines.append(f"git        {remote} → auth `{name}`")
        if self.kept.get("install"):
            lines.append(f"install    {len(self.kept['install'])} command(s), kept")
        if self.compose:
            lines.append(f"compose    {OVERRIDE_NAME}'s compose:, kept")
        if self.local_mcp:
            lines.append(f"mcp        {OVERRIDE_NAME}'s MCP servers, kept")
        if self.rules:
            lines.append(f"rules      {rules.RULES_NAME}, from {', '.join(self.rules)}")
        return lines


def run(
    root: Path,
    ui: UI,
    preselect: str | None = None,
    global_: bool = False,
    checks: Sequence[Check] = (),
    current: Answers | None = None,
    kept_compose: str | None = None,
    kept_mcp: dict[str, Any] | None = None,
    kept_auth: dict[str, Any] | None = None,
) -> Answers | None:
    """Propose settings from what is found, and ask each only when the user
    wants to go through them; None when the user chose not to write the
    result. global_: your default settings, for no folder in particular.
    checks: whether Docker is ready, shown first. current: the settings there
    are (see `current`): each kept unless the user picks it to change.
    kept_compose, kept_mcp, kept_auth: agbox.local.yaml's `compose:`,
    agent.mcp and the `auth` entries its servers use, kept when starting
    over."""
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
    steps += [_agents, _login, _base]
    if compose and compose.services:
        steps.append(_services)
    steps.append(_internet)
    if in_repo and _is_toplevel(root):
        steps.append(_workspace)
    remotes = _remote_repos(root) if in_repo else []
    ssh_agents: list[tuple[sshkeys.Agent, Sequence[sshkeys.PublicKey]]] = []
    if remotes:
        steps.append(_git_remotes)
        if shutil.which("ssh-add"):
            ssh_agents = [(a, sshkeys.agent_keys(a)) for a in sshkeys.agents()]
    steps.append(_hidden)
    if not global_:
        steps.append(_rules)
    if in_repo:
        steps.append(_gitignore)

    ui.banner()
    doing = "Changing" if current is not None else "Setting up"
    if global_:
        ui.write(
            f"   {doing} {ui.bold('your global sandbox')}: for every folder "
            "without its own agbox.yaml"
        )
    else:
        ui.write(f"   {doing} a sandbox for {ui.bold(str(root))}")
    for check in checks:
        if check.ok:
            ui.done(check.text)
        else:
            ui.note(f"⚠ {check.text}")
    # Global: no folder to look at; agents are recognized by their home files.
    context = Context(
        root=Path.home() if global_ else root,
        compose=compose,
        preselect=preselect,
        is_global=global_,
        ssh_agents=ssh_agents,
        remotes=remotes,
        current=current,
    )
    if current is not None:
        return _review(steps, ui, context, current, has_git)
    answers = _kept(
        _answer(steps, _Proposals(), context), kept_compose, kept_mcp, kept_auth
    )
    if not global_:
        fit = _fit_hidden(root, answers.hidden)
        _note_refusals(ui, fit)
        answers.hidden = fit.patterns
    ui.box("proposed from what is here", answers.summary(has_git))
    choice = ui.select(
        [
            "Use these  recommended",
            "Go through each setting",
            "Cancel  write nothing",
        ],
        USE_THESE,
    )
    if choice == CANCEL:
        return None
    if choice == USE_THESE:
        if not global_ and fit.unsolved:
            answers.hidden = _settle_hidden(ui, root, answers.hidden)
        return answers
    answers = _kept(_answer(steps, ui, context), kept_compose, kept_mcp, kept_auth)
    ui.box("your sandbox", answers.summary(has_git))
    if not ui.confirm("Write agbox.yaml with these settings?", True):
        return None
    return answers


def _kept(
    answers: Answers,
    compose: str | None,
    mcp: dict[str, Any] | None,
    auth: dict[str, Any] | None = None,
) -> Answers:
    answers.compose = compose
    answers.local_mcp = dict(mcp or {})
    # The tokens the kept servers use; a credential of the same name the
    # git steps just set is theirs.
    answers.auth = {**(auth or {}), **answers.auth}
    return answers


# What each step asks about, for picking what to change.
TITLES: dict[Step, str] = {}


def _review(
    steps: Sequence[Step],
    ui: UI,
    context: Context,
    answers: Answers,
    has_git: bool,
) -> Answers | None:
    """Settings there are: the user picks what to change, the steps for those
    ask (each proposing what is set now), and the rest stays as it is."""
    ui.box("set now", answers.summary(has_git))
    answers = copy.deepcopy(answers)  # context.current stays what is set now
    asked = [step for step in steps if step in TITLES]
    picked = ui.checkbox([TITLES[step] for step in asked], [False] * len(asked))
    chosen = [asked[i] for i in picked]
    if _git_remotes in chosen:
        # Chosen again for every remote: the credentials they had go, but
        # for those MCP servers use.
        used = mcp_auth_names(answers.kept.get("agent_mcp"), answers.local_mcp)
        answers.auth = {n: a for n, a in answers.auth.items() if n in used}
        answers.access = {}
    for number, step in enumerate(chosen, 1):
        step(ui, number, len(chosen), answers, context)
    moving = not answers.local and not context.is_global
    if moving:
        answers.local = ui.confirm(
            f"Move your own settings (agent.login, auth, git) from {CONFIG_NAME} "
            f"to {OVERRIDE_NAME}, kept out of git?",
            True,
        )
    if not chosen and not (moving and answers.local):
        return None
    if answers.local and _gitignore in steps:
        _gitignore(ui, 1, 1, answers, context)
    return answers


def _answer(steps: Sequence[Step], ui: UI, context: Context) -> Answers:
    answers = Answers(agents=[])
    for number, step in enumerate(steps, 1):
        step(ui, number, len(steps), answers, context)
    return answers


class _Proposals:
    """A UI that shows nothing and takes every default: what the steps
    propose, for the first screen."""

    def banner(self) -> None:
        pass

    def write(self, text: str = "") -> None:
        pass

    def step(self, number: int, total: int, title: str, hint: str = "") -> None:
        pass

    def note(self, text: str) -> None:
        pass

    def done(self, text: str) -> None:
        pass

    def box(self, title: str, lines: Sequence[str]) -> None:
        pass

    def bold(self, text: str) -> str:
        return text

    def select(self, options: Sequence[str], default: int = 0) -> int:
        return default

    def checkbox(
        self, options: Sequence[str], checked: Sequence[bool], need_one: bool = False
    ) -> list[int]:
        return [i for i, c in enumerate(checked) if c]

    def text(self, prompt: str, default: str = "") -> str:
        return default

    def confirm(self, prompt: str, default: bool = True) -> bool:
        return default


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
    now = context.current.git_identity if context.current else {}
    if ui.select(options, 1 if now else 0) == len(options) - 1:
        custom_name = ui.text(
            "Name", now.get("name") or (f"{name} (agent)" if name else "Agent")
        )
        custom_email = ui.text("Email", now.get("email") or email or "")
        answers.git_identity = {
            k: v for k, v in (("name", custom_name), ("email", custom_email)) if v
        }
        if not answers.local:
            ui.note("Kept in agbox.yaml; if you commit that file, others see it too.")
    else:
        answers.git_identity = {}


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
        name == wanted
        or (context.current is not None and name in context.current.agents)
        or (not wanted and not context.current and bool(found.get(name)))
        for name in names
    ]
    if not any(checked):
        checked[0] = True
    answers.agents = [names[i] for i in ui.checkbox(labels, checked, need_one=True)]
    others = {} if context.is_global else detect.other_agents(root)
    if others:
        listed = ", ".join(f"{title} ({', '.join(m)})" for title, m in others.items())
        ui.note(f"Also found signs of {listed}: not supported yet.")


def _login(ui: UI, number: int, total: int, answers: Answers, context: Context) -> None:
    proxied = [AGENTS[a] for a in answers.agents if AGENTS[a].credential]
    if not proxied:
        ui.step(number, total, "Login")
        ui.note("The agents chosen keep their login in the sandbox.")
        return
    titles = ", ".join(a.title for a in proxied)
    ui.step(
        number,
        total,
        "Login",
        f"Where {titles} keeps its login. On this machine: agbox's proxy adds it\n"
        "to the agent's API calls, so the agent can use it but never take it.",
    )
    here = _can_make_token(proxied)
    if context.current is not None:
        here = context.current.agent_login == "host"
    choice = ui.select(
        [
            "On this machine  a long-lived token from `claude setup-token`"
            + ("  recommended" if here else ""),
            "In the sandbox  sign in there; the agent can read its login",
        ],
        LOGIN_HOST if here else LOGIN_INSIDE,
    )
    answers.agent_login = "host" if choice == LOGIN_HOST else "sandbox"


def _can_make_token(agents: Sequence[Agent]) -> bool:
    """Whether the agents' CLIs are on this machine, to make the token with
    (`claude setup-token`): then keeping the login here is recommended."""
    return any(shutil.which(a.command[0]) for a in agents)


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
    now = context.current.image if context.current else None
    if context.current is not None:
        default = values.index(now if now in values else "custom" if now else None)
    choice = values[ui.select(options, default)]
    if choice == "custom":
        while True:
            choice = ui.text(
                "Image or Dockerfile (e.g. python:3.12-slim, ./docker/Dockerfile)",
                now if now and now not in values else "",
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
    now = context.current
    default = PICK_SERVICES
    if now is not None:
        default = (
            WHOLE_NETWORK
            if now.network
            else PICK_SERVICES
            if now.services
            else NO_SERVICES
        )
    how = ui.select(
        [
            "Only the services I pick  recommended",
            "The whole network  every container on "
            f"{'`' + networks[0] + '`' if len(networks) == 1 else 'it'}",
            "None",
        ],
        default,
    )
    answers.services, answers.network = [], None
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
        checked.append(
            service.name in now.services if now is not None else service.is_data
        )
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
    now = context.current
    choice = ui.select(
        ["Strict  only listed domains  recommended", "Open  the whole internet"],
        1 if now is not None and now.outbound == "open" else 0,
    )
    answers.outbound = "open" if choice == 1 else "strict"


def _is_toplevel(root: Path) -> bool:
    """Whether `root` is its repository's top folder: an isolated workspace
    clones the whole repository, so a subfolder can't have one."""
    top = _git(root, "rev-parse", "--show-toplevel")
    return top is not None and Path(top).resolve() == root.resolve()


def _workspace(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    ui.step(
        number,
        total,
        "Workspace",
        "Shared: the agent works in this folder; you see its changes as it makes\n"
        "them. Isolated: it works in a clone of its own, and only its commits\n"
        "come out (`agbox fetch`, or a push): nothing it writes reaches this\n"
        "folder, its git hooks or config. Isolated sees only what is committed.",
    )
    now = context.current
    isolated = now is not None and now.workspace == WORKSPACE_ISOLATED
    choice = ui.select(
        [
            "Shared  this folder itself",
            "Isolated  a clone of its own; only commits come out  safest",
        ],
        WORKSPACE_ISOLATED_CHOICE if isolated else WORKSPACE_SHARED_CHOICE,
    )
    answers.workspace = (
        WORKSPACE_ISOLATED if choice == WORKSPACE_ISOLATED_CHOICE else WORKSPACE_SHARED
    )
    if answers.workspace != WORKSPACE_ISOLATED:
        return
    if _git(context.root, "rev-parse", "--verify", "--quiet", "HEAD") is None:
        ui.note(
            "This repository has no commit yet: make one before the first start, "
            "which clones it."
        )
    ui.note(
        "Commit what the agent should see. Files git doesn't hold (a local "
        "configuration):\n`sandbox.copy` in agbox.yaml brings them in."
    )


def _remote_repos(root: Path) -> list[gitrepos.Remote]:
    """The folder's remotes, one each (its fetch URL)."""
    found: list[gitrepos.Remote] = []
    for remote in gitrepos.read(root):
        if all(r.name != remote.name for r in found):
            found.append(remote)
    return found


# The git step's first choices, and what one remote can get.
USE_GIT, CHANGE_ONE, NO_GIT = range(3)
SSH_KEY, TOKEN, NOTHING = range(3)


def _git_remotes(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    ui.step(
        number,
        total,
        "Git remotes",
        "How the agent fetches from and pushes to each remote. An SSH key stays\n"
        "in your SSH agent, a token on this machine: the agent never holds\n"
        "either. A token goes to its remote's repository alone; an SSH key can\n"
        "sign for any host the sandbox reaches, so give each project its own.",
    )
    now = context.current.access if context.current else {}
    if now:
        ui.note(
            "Set now: "
            + ", ".join(f"{remote} → auth `{name}`" for remote, name in now.items())
            + "; what you choose here replaces it."
        )
    choices = [_proposed(remote, context) for remote in context.remotes]
    while True:
        for choice in choices:
            ui.write(
                f"   {choice.remote.name}  {choice.remote.shown}  → {choice.shown}"
            )
        picked = ui.select(
            [
                "Use these",
                "Change one",
                "None  the agent doesn't fetch or push",
            ],
            USE_GIT,
        )
        if picked == NO_GIT:
            answers.git = []
            return
        if picked == USE_GIT:
            answers.git = [c for c in choices if c.ssh is not None or c.token]
            return
        index = ui.select([f"{c.remote.name}  {c.remote.shown}" for c in choices], 0)
        choices[index] = _change(ui, choices[index], context)


def _proposed(remote: gitrepos.Remote, context: Context) -> GitChoice:
    """HTTPS: a token. SSH: a new key for this remote alone (in 1Password if
    you use it, else in ~/.ssh), never one of yours you use elsewhere: those
    are under "Change one"."""
    if remote.ssh is None:
        if remote.url.startswith("https://") and remote.repo is not None:
            return GitChoice(remote, token=True)
        return GitChoice(remote)
    return GitChoice(remote, _new_key(remote, context))


def _new_key(remote: gitrepos.Remote, context: Context) -> SshChoice | None:
    """A new key for one remote: hosts take a deploy key for one repository."""
    agents = [agent for agent, _ in context.ssh_agents]
    onepassword = next((a for a in agents if a.name == sshkeys.ONEPASSWORD), None)
    usual = next((a for a in agents if a.name == sshkeys.YOUR_AGENT), None)
    project = f"{context.root.name}-{remote.name}"
    if onepassword and sshkeys.onepassword_cli():
        return SshChoice(
            f"in 1Password (agbox: {project})", onepassword, for_remote=remote.name
        )
    if usual:
        path = sshkeys.new_key_path(project)
        return SshChoice(
            f"~/.ssh/{path.name}", usual, new_file=path, for_remote=remote.name
        )
    return None


def _change(ui: UI, choice: GitChoice, context: Context) -> GitChoice:
    remote = choice.remote
    kind = ui.select(
        [
            "SSH key  from your SSH agent",
            "Token  kept on this machine; asked for after this",
            "Nothing",
        ],
        SSH_KEY if remote.ssh is not None else TOKEN,
    )
    if kind == TOKEN:
        return GitChoice(remote, token=True)
    if kind == NOTHING:
        return GitChoice(remote)
    options, keys = _ssh_choices(context)
    agents = {agent.name for agent, _ in context.ssh_agents}
    others = sorted(
        agents
        - {sshkeys.YOUR_AGENT}
        - ({sshkeys.ONEPASSWORD} if sshkeys.onepassword_cli() else set())
    )
    if others:
        ui.note(
            f"{' and '.join(others)}: make a new key in the app, then run "
            "`agbox init` again to choose it."
        )
    if not keys:
        ui.note("No SSH agent is running here to hold a key; start one first.")
        return GitChoice(remote)
    return GitChoice(remote, keys[ui.select(options, 0)])


def _key_label(key: sshkeys.PublicKey) -> str:
    return f"{key.comment or key.fingerprint} ({key.line.split()[0]})"


def _ssh_choices(context: Context) -> tuple[list[str], list[SshChoice]]:
    """The SSH keys to choose from: new ones, those your agents hold, key
    files to add to your agent."""
    agents = [agent for agent, _ in context.ssh_agents]
    options: list[str] = []
    choices: list[SshChoice] = []
    onepassword = next((a for a in agents if a.name == sshkeys.ONEPASSWORD), None)
    # Key files go to an agent that takes them with ssh-add: not an app's.
    usual = next((a for a in agents if a.name == sshkeys.YOUR_AGENT), None)
    name = context.root.name
    if onepassword and sshkeys.onepassword_cli():
        options.append("New key for this project, made in 1Password")
        choices.append(SshChoice(f"new key in 1Password (agbox: {name})", onepassword))
    if usual:
        path = sshkeys.new_key_path(name)
        shown = f"~/.ssh/{path.name}"
        options.append(f"New key for this project, {shown}, added to your SSH agent")
        choices.append(SshChoice(f"new key {shown}", usual, new_file=path))
    held: set[str] = set()
    for agent, keys in context.ssh_agents:
        for key in keys:
            held.add(key.fingerprint)
            label = _key_label(key)
            options.append(f"{label}  in {agent.name}")
            choices.append(SshChoice(f"{label} in {agent.name}", agent, key))
    if usual:
        for path, key in sshkeys.key_files():
            if key.fingerprint in held:
                continue
            private = path.with_suffix("")
            if not private.is_file():
                continue
            options.append(f"~/.ssh/{path.name}  key file, added to your SSH agent")
            choices.append(
                SshChoice(f"~/.ssh/{path.name}", usual, key, key_file=private)
            )
    return options, choices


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
    now = context.current
    checked = [
        s.pattern in now.hidden if now is not None else s.checked for s in candidates
    ]
    chosen = ui.checkbox(labels, checked)
    hidden = [candidates[i].pattern for i in chosen]
    others = [p for p in now.hidden if p not in hidden] if now is not None else []
    others = [p for p in others if all(p != c.pattern for c in candidates)]
    extra = ui.text(
        "More patterns, comma-separated (e.g. storage/app/private/, *.p8)",
        ", ".join(others),
    )
    for pattern in (p.strip() for p in extra.split(",")):
        if pattern and pattern not in hidden:
            hidden.append(pattern)
    # The proposals have nobody to ask: `run` settles what they hide.
    if not context.is_global and not isinstance(ui, _Proposals):
        hidden = _settle_hidden(ui, root, hidden)
    answers.hidden = hidden


def _settle_hidden(ui: UI, root: Path, hidden: list[str]) -> list[str]:
    """`hidden` as the start will accept it: what it would refuse is refused
    here, before anything is written, and asked again."""
    while (fit := _fit_hidden(root, hidden)).refusals:
        _note_refusals(ui, fit)
        answer = ui.text(
            "Patterns, comma-separated: change or remove the one refused"
            if fit.unsolved
            else "Patterns, comma-separated: Enter hides the folder too",
            ", ".join(fit.patterns),
        )
        hidden = [p for p in dict.fromkeys(p.strip() for p in answer.split(",")) if p]
    return hidden


@dataclass(frozen=True)
class _HiddenFit:
    """Patterns for `hidden`, with the folders added that make them work."""

    patterns: list[str]
    added: list[str]
    refusals: list[str]  # why: the first refusal, and one no folder solves
    unsolved: bool  # the start would still refuse the patterns


def _fit_hidden(root: Path, patterns: Sequence[str]) -> _HiddenFit:
    """On a disk that ignores case, a file can have too many spellings to be
    hidden, but its folder never has. Each such file's folder is added, and
    every pattern stays, so nothing one matched becomes visible. A file in the
    root has no folder to hide: that is left to the user."""
    files, dirs = hiding.resolve(root, patterns)
    left = sorted(set(files) - set(dirs))
    added: list[str] = []
    refusals: list[str] = []
    unsolved = False
    while not unsolved:
        try:
            spellings.cover(left, root)
            break
        except ConfigError as error:
            folder = _folder_to_hide(error, left, root)
            unsolved = folder is None
            if unsolved or not refusals:
                refusals.append(str(error).removeprefix("not started: "))
        if folder is not None:
            added.append(hiding.folder_pattern(folder, root))
            left = [f for f in left if folder not in f.parents]
    fitted = list(dict.fromkeys([*patterns, *added]))
    return _HiddenFit(fitted, added, refusals, unsolved)


def _folder_to_hide(error: ConfigError, files: list[Path], root: Path) -> Path | None:
    """The folder whose hiding answers `error`, the refusal of one of `files`."""
    if not isinstance(error, spellings.TooManySpellingsError):
        return None
    if error.path.parent != root:
        return error.path.parent
    # A file in the root only over the total: another file's folder makes room,
    # the one with the most spellings first.
    nested = [f for f in files if f.parent != root] if error.in_all else []
    return max(nested, key=lambda f: spellings.count(f.name)).parent if nested else None


def _note_refusals(ui: UI, fit: _HiddenFit) -> None:
    for refusal in fit.refusals:
        ui.note(refusal)
    if fit.added:
        ui.note(f"Proposed: hide everything in {', '.join(fit.added)} too.")


def _rules(ui: UI, number: int, total: int, answers: Answers, context: Context) -> None:
    ui.step(
        number,
        total,
        "Agent rules",
        f"{rules.RULES_NAME}: how agents should behave here (untrusted content,\n"
        "secrets, asking before what is hard to undo). Yours to edit; read-only\n"
        "in the sandbox. Guidance only: the sandbox's limits hold without it.",
    )
    targets = rules.targets(context.root, answers.agents)
    if not targets:
        ui.note("None of the chosen agents reads an instruction file agbox knows.")
        return
    if (context.root / rules.RULES_NAME).exists():
        ui.note(f"{rules.RULES_NAME} is already here; it is kept as it is.")
    if ui.confirm(f"Add it, pointed to from {' and '.join(targets)}?", True):
        answers.rules = targets


def _gitignore(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    root = context.root
    shared, local = settings_names(root)
    ui.step(
        number,
        total,
        ".gitignore",
        f"{shared} is meant to be committed; {local} holds personal\n"
        "additions and should stay out of git.",
    )
    if _git(root, "check-ignore", "-q", local, ok_codes=(0,)) is not None:
        ui.done(f"{local} is already ignored")
        return
    answers.gitignore = ui.confirm(f"Add {local} to .gitignore?", True)


def current(config: Config) -> Answers:
    """Answers that write `config`'s settings back as they are: what `run`
    starts from in a folder (or your global settings) that has them."""
    from .config import compose_section, has_own

    scope = GLOBAL_SCOPE if config.is_global else config.folder_id
    auth: dict[str, dict[str, Any]] = {}
    for name, entry in config.auth.items():
        if entry.scope != scope:
            continue  # your global settings' own, under the folder's
        auth[name] = entry.written
    # An added project's credentials are merged in from its own settings
    # (config._merge_project): they stay there, never written here.
    access = {
        key: name
        for key, name in config.git_access.items()
        if name in config.auth and config.auth[name].stored is None
    }
    return Answers(
        agents=list(config.agents),
        image=config.image,
        services=list(config.services),
        network=config.network,
        hidden=list(config.hidden),
        git_identity=dict(config.git_identity),
        outbound=config.outbound,
        workspace=config.workspace,
        agent_login=config.agent_login,
        auth=auth,
        access=access,
        kept={
            "agent_settings": config.agent_settings,
            "agent_mcp": config.agent_mcp,
            "self_analysis": config.self_analysis,
            "install": list(config.install),
            "host_values": dict(config.host_values),
            "host_access": config.host_access,
            "replace": dict(config.replace),
            "copy": list(config.copy),
            "projects": _written_projects(config),
        },
        compose=compose_section(config.texts.get(OVERRIDE_NAME)),
        local_mcp=config.local_mcp,
        local=not config.is_global and not has_own(config.texts.get(CONFIG_NAME)),
    )


def texts(answers: Answers, global_: bool = False) -> dict[str, str | None]:
    """The files the answers make, by name: agbox.yaml, and agbox.local.yaml
    (None: not written) with your own settings and the kept agent.mcp and
    `compose:`."""
    from . import config

    local = answers.local and not global_
    own: dict[str, Any] = {
        "agent_login": answers.agent_login,
        "auth": answers.auth,
        "access": answers.access,
        "git_identity": answers.git_identity,
    }
    shared = config.render(
        answers.agents,
        image=answers.image,
        services=answers.services,
        network=answers.network,
        hidden=answers.hidden,
        outbound=answers.outbound,
        workspace=answers.workspace,
        shared=local,
        **({} if local else own),
        **answers.kept,
    )
    mcp = answers.local_mcp
    if global_ and not answers.compose and not mcp:
        return {CONFIG_NAME: shared, OVERRIDE_NAME: None}
    if local and (answers.has_own or answers.compose or mcp):
        mine = config.render_local(**own, compose=answers.compose, local_mcp=mcp)
    elif answers.compose or mcp:
        mine = config.render_local(compose=answers.compose, local_mcp=mcp, own=False)
    else:
        mine = None
    return {CONFIG_NAME: shared, OVERRIDE_NAME: mine}


def write(root: Path, answers: Answers, global_: bool = False) -> dict[str, str]:
    """The files from the answers (see `texts`), the .gitignore line if
    wanted and the agent rules; returns each file written, by name."""
    from . import config

    written = {k: v for k, v in texts(answers, global_).items() if v is not None}
    # Into the files the folder uses: a second instance's own where it has them.
    settings_name, local_name = config.settings_names(root)
    if OVERRIDE_NAME in written:
        kept = config.compose_part(written[OVERRIDE_NAME])
        if kept != config.compose_part(answers.compose and f"{answers.compose}\n"):
            raise config.ConfigError(
                f"{OVERRIDE_NAME}: its compose: could not be kept as it was; "
                "nothing was written"
            )
        config.write_in_folder(root / local_name, written[OVERRIDE_NAME])
    config.write_in_folder(root / settings_name, written[CONFIG_NAME])
    if answers.gitignore:
        add_to_gitignore(root)
    if answers.rules:
        rules.add(root, answers.agents)
    return written


def add_to_gitignore(root: Path) -> None:
    from . import config

    path = root / ".gitignore"
    config.refuse_link(path)
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    lead = "\n" if text and not text.endswith("\n") else ""
    config.write_in_folder(
        path,
        lead
        + ("\n" if text else "")
        + f"# agbox: personal sandbox additions\n{config.settings_names(root)[1]}\n",
        append=True,
    )


def _git(root: Path, *args: str, ok_codes: tuple[int, ...] = (0,)) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args], capture_output=True, text=True
        )
    except OSError:
        return None
    return result.stdout.strip() if result.returncode in ok_codes else None


TITLES.update(
    {
        _identity: "Git identity  the name and email on the agent's commits",
        _agents: "Agents",
        _login: "Login  where the agent's login is kept",
        _base: "Base image",
        _services: "Services  what it reaches in your compose stack",
        _internet: "Internet  strict or open",
        _workspace: "Workspace  this folder, or a clone of its own",
        _git_remotes: "Git remotes  credentials for fetching and pushing",
        _hidden: "Hidden files",
    }
)


def _written_projects(config: Config) -> list[Any]:
    """`sandbox.projects` as agbox.yaml writes it, each entry as it is."""
    from .config import parse

    data = parse(config.texts.get(CONFIG_NAME) or "") or {}
    group = data.get("sandbox") if isinstance(data, dict) else None
    value = group.get("projects") if isinstance(group, dict) else None
    return list(value) if isinstance(value, list) else []
