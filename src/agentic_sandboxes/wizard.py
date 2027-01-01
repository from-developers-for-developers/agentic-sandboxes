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

from . import approval, detect, gitrepos, hidden, rules, workspace
from .agents import AGENTS
from .config import (
    CONFIG_NAME,
    DEFAULT_HIDDEN,
    GLOBAL_SCOPE,
    OVERRIDE_NAME,
    Config,
    inject_auth_names,
    is_repository,
    mcp_auth_names,
    project_name,
    settings_names,
    tool_auth_names,
)
from .docker import DEFAULT_IMAGE, Check

# The services step's choices, in the order shown.
PICK_SERVICES, NO_SERVICES = range(2)
# How many found files a hidden-file choice names.
FOUND_SHOWN = 3
# How many secret-looking files are listed before the agent sets up.
EMPTIED_SHOWN = 12
# The first screen's choices.
USE_THESE, BY_AGENT, GO_THROUGH, CANCEL = range(4)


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
    # The folder's git remotes, one per repository, SSH hosts resolved.
    remotes: Sequence[gitrepos.Remote] = ()
    # Run again: the settings there are now, each step's proposal.
    current: Answers | None = None
    # A folder of repositories: those it holds that become projects.
    repositories: Sequence[str] = ()


Step = Callable[[UI, int, int, "Answers", Context], None]


@dataclass(frozen=True)
class GitChoice:
    """How the agent reaches one remote: with a token, whose place init asks
    after (this machine or a password manager), or with nothing."""

    remote: gitrepos.Remote
    token: bool = False

    @property
    def shown(self) -> str:
        if self.token:
            return f"token (auth `{token_name(self.remote)}`)"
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
    hidden: list[str] = field(default_factory=list)
    # Those of `hidden` that match nothing git brings into the sandbox now.
    standing: list[str] = field(default_factory=list)
    git_identity: dict[str, str] = field(default_factory=dict)
    outbound: str = "strict"
    gitignore: bool = False
    rules: list[str] = field(default_factory=list)  # files that point to them
    # A folder of repositories: the repositories inside that become
    # projects (kept["projects"] lists them), by name.
    repositories: list[str] = field(default_factory=list)
    git: list[GitChoice] = field(default_factory=list)
    # What agbox.yaml gets, once the keys are ready (a new key made, a key
    # file added to the agent): see cli/initialization.py.
    auth: dict[str, dict[str, Any]] = field(default_factory=dict)
    access: dict[str, str] = field(default_factory=dict)
    # Run again: what no step asks about, kept as it was (agent.settings,
    # agent.mcp, agent.env, agent.self_analysis, agent.upgrade, sandbox.install,
    # sandbox.setup, sandbox.host_values, sandbox.copy, security.host_ports,
    # security.api_tokens, security.inject, security.mcp_log, security.mcp_log_mask,
    # security.replace), and agbox.local.yaml's agent.mcp and (as
    # config.local_kept reads them) agent.env, sandbox.memory, sandbox.mounts,
    # sandbox.shared, security.api_tokens and security.inject as written.
    kept: dict[str, Any] = field(default_factory=dict)
    local_kept: dict[str, Any] = field(default_factory=dict)
    local_mcp: dict[str, Any] = field(default_factory=dict)
    # Your own settings (auth, git) go to agbox.local.yaml; your
    # global settings, or a folder that keeps them in agbox.yaml, say False.
    # local_mcp goes to agbox.local.yaml either way.
    local: bool = True
    # The rest is left to the agent (agentsetup.py): these are the safe
    # defaults it starts with.
    by_agent: bool = False
    # The secret-looking files git holds that `hidden` makes empty.
    emptied: list[str] = field(default_factory=list)

    @property
    def has_own(self) -> bool:
        """Whether any of your own settings differs from the default."""
        return bool(self.auth or self.access or self.git_identity)

    def summary(self, uses_git: bool) -> list[str]:
        lines = []
        if self.repositories:
            lines.append(
                f"projects   {', '.join(self.repositories)}: each its own clone; "
                "this folder is not cloned"
            )
        lines += [
            f"agents     {', '.join(AGENTS[a].title for a in self.agents)}",
            f"base       {self.image or 'agbox default (' + DEFAULT_IMAGE + ')'}",
        ]
        for name in self.agents:
            settings = agent_settings(self, name)
            if AGENTS[name].default_model:
                model = settings.get("model") or f"{AGENTS[name].title}'s default"
                lines.append(f"model      {model}")
            if _holds(settings, AGENTS[name].all_permissions):
                lines.append("allowed    everything, without asking")
        lines.append(
            f"reaches    {', '.join(self.services) if self.services else 'no services'}"
        )
        shown = [p for p in self.hidden if p not in self.standing]
        nothing = "nothing found in git" if self.standing else "nothing"
        lines.append(f"hidden     {', '.join(shown) or nothing}")
        if self.standing:
            lines.append(f"           if ever added: {', '.join(self.standing)}")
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
        for choice in self.git:
            lines.append(f"git        {choice.remote.name} → {choice.shown}")
        if not self.git:
            for remote, name in self.access.items():
                lines.append(f"git        {remote} → auth `{name}`")
        if self.kept.get("install"):
            lines.append(f"install    {len(self.kept['install'])} command(s), kept")
        if self.kept.get("setup"):
            lines.append(f"setup      {len(self.kept['setup'])} command(s), kept")
        if self.local_kept:
            lines.append(
                f"yours      {OVERRIDE_NAME}'s {', '.join(sorted(self.local_kept))}, "
                "kept"
            )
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
    kept_local: dict[str, Any] | None = None,
    kept_mcp: dict[str, Any] | None = None,
    kept_auth: dict[str, Any] | None = None,
) -> Answers | None:
    """Propose settings from what is found, and ask each only when the user
    wants to go through them; None when the user chose not to write the
    result. global_: your default settings, for no folder in particular.
    checks: whether Docker is ready, shown first. current: the settings there
    are (see `current`): each kept unless the user picks it to change.
    kept_local, kept_mcp, kept_auth: agbox.local.yaml's agent.env,
    sandbox.memory, sandbox.mounts, sandbox.shared and security.api_tokens
    (config.local_kept), agent.mcp and the `auth` entries those use, kept when
    starting over."""
    has_git = shutil.which("git") is not None
    # A folder of repositories, set up for the first time: those it holds,
    # asked about first; the folder's own git (none) is not used.
    found = (
        repositories(root)
        if not global_ and current is None and not is_repository(root)
        else []
    )
    in_repo = (
        not global_
        and not found
        and has_git
        and _git(root, "rev-parse", "--is-inside-work-tree") == "true"
    )
    compose = None if global_ else detect.compose(root)
    steps: list[Step] = []
    if has_git:
        steps.append(_identity)
    steps += [_agents, _model, _permissions, _base]
    if compose and compose.services:
        steps.append(_services)
    steps.append(_internet)
    remotes = _remote_repos(root) if in_repo else []
    if remotes:
        steps.append(_git_remotes)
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
    picked: list[str] = []
    if found:
        ui.write(
            "   This folder is not a git repository, and holds these: each one you "
            "keep\n"
            "   is a project of the sandbox (`sandbox.projects`), cloned at its own "
            "path.\n"
            "   Nothing else of the folder goes in; it keeps the settings."
        )
        chosen = ui.checkbox(found, [True] * len(found), need_one=True)
        picked = [found[i] for i in chosen]
    # Global: no folder to look at; agents are recognized by their home files.
    context = Context(
        root=Path.home() if global_ else root,
        compose=compose,
        preselect=preselect,
        is_global=global_,
        remotes=remotes,
        current=current,
        repositories=picked,
    )
    if current is not None:
        return _review(steps, ui, context, current, has_git)
    answers = _kept(
        _answer(steps, _Proposals(), context), kept_local, kept_mcp, kept_auth
    )
    ui.box("proposed from what is here", answers.summary(has_git))
    options = {
        USE_THESE: "Use these  recommended",
        BY_AGENT: "Let the agent set it up  it reads the project, asks you, "
        "proposes the rest",
        GO_THROUGH: "Go through each setting",
        CANCEL: "Cancel  write nothing",
    }
    if global_:
        del options[BY_AGENT]  # no project to look at
    while True:
        choice = list(options)[ui.select(list(options.values()), USE_THESE)]
        if choice != BY_AGENT:
            break
        if _left_to_agent(ui, answers):
            return answers
    if choice == CANCEL:
        return None
    if choice == USE_THESE:
        # Never proposed, so asked: the one answer that lets the agent do more.
        _ask_permissions(ui, answers)
        return answers
    answers = _kept(_answer(steps, ui, context), kept_local, kept_mcp, kept_auth)
    ui.box("your sandbox", answers.summary(has_git))
    if not ui.confirm("Write agbox.yaml with these settings?", True):
        return None
    return answers


def _left_to_agent(ui: UI, answers: Answers) -> bool:
    """Say what the agent will read before it starts, and ask; on a yes,
    `answers` are the safe defaults its setup session runs with."""
    given = [
        name
        for name in ("mounts", "api_tokens", "inject")
        if answers.local_kept.get(name)
    ]
    if answers.local_mcp or given:
        ui.note(
            f"{OVERRIDE_NAME} already gives the agent MCP servers, tokens or "
            "folders of this machine; it sets up only a sandbox without them. "
            "Take them out of it first, or choose another way."
        )
        return False
    agent = AGENTS[answers.agents[0]]
    if agent.skills_dir is None:
        ui.note(f"{agent.title} can't set the sandbox up yet; choose another way.")
        return False
    # Every host its login may be for: the stored kind isn't known here.
    hosts = sorted(agent.credential.hosts()) if agent.credential else ["its provider"]
    ui.write()
    ui.write(f"   {ui.bold(f'Before {agent.title} starts, what it can read:')}")
    ui.write(
        "   - every file git holds here, on every branch and tag, with its whole\n"
        "     history, and your uncommitted changes to those files. What it reads\n"
        f"     goes to {' or '.join(hosts)}.\n"
        "   - not the files git ignores or doesn't know: they stay on this machine."
    )
    if answers.emptied:
        shown = answers.emptied[:EMPTIED_SHOWN]
        more = len(answers.emptied) - len(shown)
        ui.write("   These look like secrets, and are hidden (empty files):")
        for path in shown:
            ui.write(f"     {approval.shown(path)}")
        if more:
            ui.write(f"     and {more} more")
        ui.write(
            "   Only the files are: git's history of them can still be read (git\n"
            "   show). A secret committed here is best replaced."
        )
    else:
        ui.write("   No file git holds here looks like a secret.")
    ui.write(
        "   It gets no git token, no MCP server and only the listed domains. It then\n"
        "   proposes the settings, tokens it needs among them; you see them here and\n"
        "   decide, and give any token here, never in the chat."
    )
    if not ui.confirm(f"Let {agent.title} read this and set the sandbox up?", False):
        return False
    answers.by_agent = True
    answers.outbound = "strict"
    answers.git = []
    return True


def _kept(
    answers: Answers,
    local: dict[str, Any] | None,
    mcp: dict[str, Any] | None,
    auth: dict[str, Any] | None = None,
) -> Answers:
    answers.local_kept = dict(local or {})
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
        # for those MCP servers and command-line tools use.
        used = mcp_auth_names(answers.kept.get("agent_mcp"), answers.local_mcp)
        used |= tool_auth_names(
            answers.kept.get("api_tokens"), answers.local_kept.get("api_tokens")
        )
        used |= inject_auth_names(
            answers.kept.get("inject"), answers.local_kept.get("inject")
        )
        answers.auth = {n: a for n, a in answers.auth.items() if n in used}
        answers.access = {}
    for number, step in enumerate(chosen, 1):
        step(ui, number, len(chosen), answers, context)
    moving = not answers.local and not context.is_global
    if moving:
        answers.local = ui.confirm(
            f"Move your own settings (auth, git) from {CONFIG_NAME} "
            f"to {OVERRIDE_NAME}, kept out of git?",
            True,
        )
    if not chosen and not (moving and answers.local):
        return None
    if answers.local and _gitignore in steps:
        _gitignore(ui, 1, 1, answers, context)
    return answers


def _answer(steps: Sequence[Step], ui: UI, context: Context) -> Answers:
    answers = Answers(agents=[], repositories=list(context.repositories))
    if context.repositories:
        answers.kept["projects"] = project_entries(context.root, context.repositories)
    for number, step in enumerate(steps, 1):
        step(ui, number, len(steps), answers, context)
    return answers


def repositories(root: Path) -> list[str]:
    """The repositories right inside a folder that is not one (see
    workspace.git_repositories), less those the default `hidden` covers: a
    hidden folder can't be a project."""
    found = workspace.git_repositories(root)
    return [name for name in found if not hidden.match([], DEFAULT_HIDDEN, [name])[1]]


def project_entries(root: Path, names: Sequence[str]) -> list[dict[str, str]]:
    """`sandbox.projects` for repositories inside the folder (`./NAME`), each
    named after its folder; one whose name another has already gets a
    number."""
    entries: list[dict[str, str]] = []
    taken: set[str] = set()
    for name in names:
        entry = {"path": f"./{name}"}
        base = project_name(root / name)
        given, number = base, 2
        while given in taken:
            suffix = f"-{number}"
            given, number = base[: 32 - len(suffix)] + suffix, number + 1
        if given != base:
            entry["name"] = given
        taken.add(given)
        entries.append(entry)
    return entries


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


def agent_settings(answers: Answers, name: str) -> dict[str, Any]:
    """An agent's own settings (agent.settings) among the answers."""
    found = (answers.kept.get("agent_settings") or {}).get(name)
    return found if isinstance(found, dict) else {}


def _set_agent_settings(answers: Answers, name: str, settings: dict[str, Any]) -> None:
    every = dict(answers.kept.get("agent_settings") or {})
    every.pop(name, None)
    if settings:
        every[name] = settings
    answers.kept["agent_settings"] = every


def _holds(settings: dict[str, Any], part: dict[str, Any]) -> bool:
    """Whether `settings` has all of `part` (which isn't empty)."""
    return bool(part) and all(
        _holds(settings[key], value)
        if isinstance(value, dict) and isinstance(settings.get(key), dict)
        else settings.get(key) == value
        for key, value in part.items()
    )


def _with(settings: dict[str, Any], part: dict[str, Any]) -> dict[str, Any]:
    result = dict(settings)
    for key, value in part.items():
        there = result.get(key)
        nested = isinstance(value, dict) and isinstance(there, dict)
        result[key] = _with(there, value) if nested else copy.deepcopy(value)  # type: ignore[arg-type]
    return result


def _without(settings: dict[str, Any], part: dict[str, Any]) -> dict[str, Any]:
    result = dict(settings)
    for key, value in part.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _without(result[key], value)
            if not result[key]:
                del result[key]
        elif result.get(key) == value:
            del result[key]
    return result


def _model(ui: UI, number: int, total: int, answers: Answers, context: Context) -> None:
    ui.step(
        number,
        total,
        "Model",
        "The model the agent starts with; `/model` changes it during a session.\n"
        f"Kept in {CONFIG_NAME}, so it holds for everyone who uses that file.",
    )
    for name in answers.agents:
        agent = AGENTS[name]
        if not agent.default_model:
            continue
        proposed, own = detect.model(agent)
        options = [
            proposed
            + (f"  yours, from ~/{agent.own_settings}" if own else "  recommended")
        ]
        values: list[str | None] = [proposed]
        settings = agent_settings(answers, name)
        now = settings.get("model")
        if isinstance(now, str) and now != proposed:
            options.insert(0, f"{now}  set now")
            values.insert(0, now)
        options += ["Another  a name or alias", f"{agent.title}'s own default"]
        values += ["", None]
        default = len(values) - 1 if context.current is not None and not now else 0
        choice = values[ui.select(options, default)]
        if choice == "":
            choice = ui.text("Model (e.g. opus, sonnet)", proposed)
        settings = {k: v for k, v in settings.items() if k != "model"}
        if choice:
            settings["model"] = choice
        _set_agent_settings(answers, name, settings)


def _permissions(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    ui.step(number, total, "Permissions", "Whether the agent asks before it acts.")
    _ask_permissions(ui, answers)


def _ask_permissions(ui: UI, answers: Answers) -> None:
    for name in answers.agents:
        agent = AGENTS[name]
        if not agent.all_permissions:
            continue
        settings = agent_settings(answers, name)
        ui.write(
            "   Allowed everything, it edits, runs commands and pushes without "
            "asking.\n"
            "   The sandbox's limits hold either way: its own clone, the domains "
            "listed,\n"
            "   the remotes you give a token for."
        )
        allowed = ui.confirm(
            f"Allow {agent.title} everything, without asking you?",
            _holds(settings, agent.all_permissions),
        )
        change = _with if allowed else _without
        _set_agent_settings(answers, name, change(settings, agent.all_permissions))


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
    now = context.current
    default = PICK_SERVICES
    if now is not None and not now.services:
        default = NO_SERVICES
    how = ui.select(["Only the services I pick  recommended", "None"], default)
    answers.services = []
    if how == NO_SERVICES:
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


def _remote_repos(root: Path) -> list[gitrepos.Remote]:
    """The folder's remotes, one each (its fetch URL)."""
    found: list[gitrepos.Remote] = []
    for remote in gitrepos.read(root):
        if all(r.name != remote.name for r in found):
            found.append(remote)
    return found


# The git step's first choices, and what one remote can get.
USE_GIT, CHANGE_ONE, NO_GIT = range(3)
TOKEN, NOTHING = range(2)


def _git_remotes(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    ui.step(
        number,
        total,
        "Git remotes",
        "How the agent fetches from and pushes to each remote, over HTTPS (an\n"
        "SSH remote too). The agent never holds a token, and each goes to its\n"
        "remote's repository alone.",
    )
    now = context.current.access if context.current else {}
    if now:
        ui.note(
            "Set now: "
            + ", ".join(f"{remote} → auth `{name}`" for remote, name in now.items())
            + "; what you choose here replaces it."
        )
    choices = [_proposed(remote, context) for remote in context.remotes]
    for remote in context.remotes:
        unknown = remote.https_unknown
        if unknown is not None:
            ui.note(unknown + ".")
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
            answers.git = [c for c in choices if c.token]
            return
        index = ui.select([f"{c.remote.name}  {c.remote.shown}" for c in choices], 0)
        choices[index] = _change(ui, choices[index], context)


def _proposed(remote: gitrepos.Remote, context: Context) -> GitChoice:
    """A token for each remote agbox can send one with, SSH ones too: the
    sandbox reaches them over HTTPS."""
    return GitChoice(remote, token=remote.repo is not None)


def _change(ui: UI, choice: GitChoice, context: Context) -> GitChoice:
    remote = choice.remote
    unknown = remote.https_unknown
    if unknown is not None:
        ui.note(unknown + ".")
        return GitChoice(remote)
    if remote.repo is None:
        ui.note(f"{remote.url} is not a URL agbox can send a token with.")
        return GitChoice(remote)
    kind = ui.select(
        ["Token  asked for after this", "Nothing"],
        TOKEN if choice.token else NOTHING,
    )
    return GitChoice(remote, token=kind == TOKEN)


def _hidden(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    ui.step(
        number,
        total,
        "Hidden files",
        "Hidden files and folders look empty to the agent. The sandbox gets only\n"
        "what is in git, so only what git holds is asked about.",
    )
    candidates, standing = _secrets(context)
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
    if candidates:
        hidden = [candidates[i].pattern for i in ui.checkbox(labels, checked)]
    else:
        hidden = []
        if not context.is_global:
            ui.done("nothing in git here looks like a secret")
    if now is None:
        # Not asked about: nothing here to look at, and hiding it costs nothing.
        ui.write(f"   Hidden too, if ever added: {', '.join(standing)}")
        answers.standing = standing
        if not candidates:
            answers.hidden = list(standing)
            return
    answers.emptied = sorted(
        {path for s in candidates if s.pattern in hidden for path in s.found}
    )
    others = [p for p in now.hidden if p not in hidden] if now is not None else []
    others = [p for p in others if all(p != c.pattern for c in candidates)]
    extra = ui.text(
        "More patterns, comma-separated (e.g. storage/app/private/, *.p8)",
        ", ".join(others),
    )
    for pattern in (p.strip() for p in extra.split(",")):
        if pattern and pattern not in hidden:
            hidden.append(pattern)
    if now is None:
        answers.standing = [p for p in standing if p not in hidden]
    answers.hidden = [*hidden, *answers.standing]


def _secrets(context: Context) -> tuple[list[detect.Secret], list[str]]:
    """The secret-looking files the sandbox would get, to ask about, and the
    patterns to hide without asking: the defaults, and those of files here
    that git doesn't hold. The agent never gets these from git, but they may
    be committed later, and a build from your own Dockerfile reads the folder
    itself."""
    if context.is_global:
        return [], list(DEFAULT_HIDDEN)
    root = context.root
    everything = [s for s in detect.secrets(root) if s.found]
    files: list[str] | None = None
    if context.repositories:
        files = [
            f"{name}/{file}"
            for name in context.repositories
            for file in workspace.files_going_in(root / name) or []
        ]
    elif shutil.which("git") is not None:
        files = workspace.files_going_in(root)
    if files is None:  # no repository (yet): all of it may go in
        asked = everything
    else:
        asked = [s for s in detect.secrets(root, files=files) if s.found]
    patterns = {s.pattern for s in asked}
    paths = {path for s in asked for path in s.found}
    # A file asked about is never hidden by another pattern all the same.
    others = [s.pattern for s in everything if not paths.issuperset(s.found)]
    standing = dict.fromkeys([*DEFAULT_HIDDEN, *others])
    return asked, [p for p in standing if p not in patterns]


def _rules(ui: UI, number: int, total: int, answers: Answers, context: Context) -> None:
    ui.step(
        number,
        total,
        "Agent rules",
        f"{rules.RULES_NAME}: how agents should behave here (untrusted content,\n"
        "secrets, asking before what is hard to undo). Yours to edit; read-only\n"
        "in the sandbox. Guidance only: the sandbox's limits hold without it.",
    )
    if context.repositories:
        # The folder's own instruction files are not in the sandbox: each
        # repository gets the rules, pointed to from its own.
        found = [
            f"{name}/{target}"
            for name in context.repositories
            for target in rules.targets(context.root / name, answers.agents)
        ]
        if not found:
            ui.note("None of the chosen agents reads an instruction file agbox knows.")
            return
        if ui.confirm(
            f"Add it to each repository, pointed to from {', '.join(found)}?", True
        ):
            answers.rules = found
        return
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
    from .config import has_own, local_kept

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
        hidden=list(config.hidden),
        git_identity=dict(config.git_identity),
        outbound=config.outbound,
        auth=auth,
        access=access,
        kept={
            "agent_settings": config.agent_settings,
            "agent_mcp": config.agent_mcp,
            "env": dict(config.env),
            "self_analysis": config.self_analysis,
            "upgrade": config.upgrade,
            "install": list(config.install),
            "setup": list(config.setup),
            "host_values": dict(config.host_values),
            "host_ports": list(config.host_ports),
            "api_tokens": config.api_tokens,
            "inject": config.inject,
            "limits": config.limits,
            "mcp_log": config.mcp_log,
            "mcp_log_mask": list(config.mcp_log_mask),
            "replace": dict(config.replace),
            "copy": list(config.copy),
            "folders": [folder.written for folder in config.extra_folders],
            "projects": _written_projects(config),
        },
        local_kept=local_kept(config.texts.get(OVERRIDE_NAME), config.override_file),
        local_mcp=config.local_mcp,
        local=not config.is_global and not has_own(config.texts.get(CONFIG_NAME)),
    )


def texts(answers: Answers, global_: bool = False) -> dict[str, str | None]:
    """The files the answers make, by name: agbox.yaml, and agbox.local.yaml
    (None: not written) with your own settings and the kept agent.mcp,
    agent.env, sandbox.memory, sandbox.mounts, sandbox.shared and
    security.api_tokens."""
    from . import config

    local = answers.local and not global_
    own: dict[str, Any] = {
        "auth": answers.auth,
        "access": answers.access,
        "git_identity": answers.git_identity,
    }
    shared = config.render(
        answers.agents,
        image=answers.image,
        services=answers.services,
        hidden=answers.hidden,
        outbound=answers.outbound,
        shared=local,
        **({} if local else own),
        **answers.kept,
    )
    mcp = answers.local_mcp
    kept = answers.local_kept
    if global_ and not kept and not mcp:
        return {CONFIG_NAME: shared, OVERRIDE_NAME: None}
    if local and (answers.has_own or kept or mcp):
        mine = config.render_local(**own, local_mcp=mcp, **kept)
    elif kept or mcp:
        mine = config.render_local(local_mcp=mcp, own=False, **kept)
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
        config.write_in_folder(root / local_name, written[OVERRIDE_NAME])
    config.write_in_folder(root / settings_name, written[CONFIG_NAME])
    if answers.gitignore:
        add_to_gitignore(root)
    if answers.rules:
        folders = [root / name for name in answers.repositories] or [root]
        for folder in folders:
            if not folder.is_symlink():  # found as a folder; never through a link
                rules.add(folder, answers.agents)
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
        _model: "Model  what the agent starts with",
        _permissions: "Permissions  whether the agent asks before it acts",
        _base: "Base image",
        _services: "Services  what it reaches in your compose stack",
        _internet: "Internet  strict or open",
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
