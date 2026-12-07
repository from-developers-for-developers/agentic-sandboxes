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

from . import detect, gitrepos, rules, sshkeys
from .agents import AGENTS, Agent
from .config import DEFAULT_HIDDEN, OVERRIDE_NAME
from .docker import DEFAULT_IMAGE, Check

# The services step's choices, in the order shown.
PICK_SERVICES, WHOLE_NETWORK, NO_SERVICES = range(3)
# How many found files a hidden-file choice names.
FOUND_SHOWN = 3
# The first screen's choices.
USE_THESE, GO_THROUGH, CANCEL = range(3)
# The login step's choices.
LOGIN_HOST, LOGIN_INSIDE = range(2)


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
    agent_login: str = "sandbox"
    ssh: SshChoice | None = None
    rules: list[str] = field(default_factory=list)  # files that point to them
    git_repos: list[str] = field(default_factory=list)
    # What agbox.yaml lists, once `ssh` is set up (a new key made, a key file
    # added to the agent): see cli/initialization.py.
    ssh_agent: list[str] = field(default_factory=list)
    ssh_agent_socket: str | None = None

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
        if any(AGENTS[a].credential for a in self.agents):
            lines.append(
                "login      "
                + (
                    "on this machine; the agent can't take it"
                    if self.agent_login == "host"
                    else "in the sandbox"
                )
            )
        if self.git_repos:
            shown = [
                r.replace("https://", "").removesuffix(".git") for r in self.git_repos
            ]
            lines.append(f"git token  {', '.join(shown)}")
        lines.append(f"ssh key    {self.ssh.label if self.ssh else 'none'}")
        if self.rules:
            lines.append(f"rules      {rules.RULES_NAME}, from {', '.join(self.rules)}")
        return lines


def run(
    root: Path,
    ui: UI,
    preselect: str | None = None,
    global_: bool = False,
    checks: Sequence[Check] = (),
) -> Answers | None:
    """Propose settings from what is found, and ask each only when the user
    wants to go through them; None when the user chose not to write the
    result. global_: your default settings, for no folder in particular.
    checks: whether Docker is ready, shown first."""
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
    if in_repo and _remote_repos(root):
        steps.append(_git_token)
    ssh_agents: list[tuple[sshkeys.Agent, Sequence[sshkeys.PublicKey]]] = []
    if not global_ and shutil.which("ssh-add"):
        steps.append(_ssh)
        ssh_agents = [(a, sshkeys.agent_keys(a)) for a in sshkeys.agents()]
    steps.append(_hidden)
    if not global_:
        steps.append(_rules)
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
    )
    answers = _answer(steps, _Proposals(), context)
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
        return answers
    answers = _answer(steps, ui, context)
    ui.box("your sandbox", answers.summary(has_git))
    if not ui.confirm("Write agbox.yaml with these settings?", True):
        return None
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


def _remote_repos(root: Path) -> list[tuple[str, str, gitrepos.Repo]]:
    """(remote name, URL, repository) of each remote agbox can add a token
    for."""
    found = []
    for name, url in gitrepos.remotes(root):
        repo = gitrepos.parse(url)
        if repo is not None:
            found.append((name, url, repo))
    return found


# Hosts with SSH keys for a single repository that can push (deploy keys):
# for their SSH remotes, the SSH key step is the usual way.
DEPLOY_KEY_HOSTS = ("github.com", "gitlab.com")


def _git_token(
    ui: UI, number: int, total: int, answers: Answers, context: Context
) -> None:
    ui.step(
        number,
        total,
        "Git token",
        "Fetch and push with a token kept on this machine: agbox adds it to the\n"
        "repositories you pick only, the agent never sees it, and it reaches no\n"
        "other repository. Remotes keep their URLs. For SSH remotes on GitHub or\n"
        "GitLab, a deploy key (next step) works too.",
    )
    found = _remote_repos(context.root)
    labels = [f"{name}  {repo.host}/{repo.path}" for name, _, repo in found]
    checked = [
        url.startswith("https://") or repo.host not in DEPLOY_KEY_HOSTS
        for _, url, repo in found
    ]
    chosen = ui.checkbox(labels, checked)
    answers.git_repos = []
    for index in chosen:
        url = found[index][2].url
        if url not in answers.git_repos:
            answers.git_repos.append(url)


def _ssh(ui: UI, number: int, total: int, answers: Answers, context: Context) -> None:
    ui.step(
        number,
        total,
        "SSH key",
        "A key the agent may push with over SSH, used through your SSH agent: the\n"
        "private key never enters the sandbox. Best: a key for this project only.",
    )
    agents = [agent for agent, _ in context.ssh_agents]
    options = ["None  the agent doesn't push over SSH"]
    choices: list[SshChoice | None] = [None]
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
            label = f"{key.comment or key.fingerprint} ({key.line.split()[0]})"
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
    others = sorted(
        {a.name for a in agents}
        - {sshkeys.YOUR_AGENT}
        - ({sshkeys.ONEPASSWORD} if sshkeys.onepassword_cli() else set())
    )
    if others:
        ui.note(
            f"{' and '.join(others)}: make a new key in the app, then run "
            "`agbox init` again to choose it."
        )
    if not agents:
        ui.note("No SSH agent is running here; ssh_agent in agbox.yaml needs one.")
    answers.ssh = choices[ui.select(options, 0)]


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
        ssh_agent=answers.ssh_agent,
        ssh_agent_socket=answers.ssh_agent_socket,
        agent_login=answers.agent_login,
        git_repos=answers.git_repos,
    )
    if answers.gitignore:
        add_to_gitignore(root)
    if answers.rules:
        rules.add(root, answers.agents)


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
