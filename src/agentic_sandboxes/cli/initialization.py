# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox init`: settings for a folder, or your global ones."""

from __future__ import annotations

import getpass
import re
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

from .. import approval, credentials, docker, generate, gitrepos, outbound, sshkeys
from .. import config as cfg
from ..errors import AgboxError
from .sandbox import known_agent

if TYPE_CHECKING:
    from .. import tui, wizard


def init(start: Path, name: str | None = None, interactive: bool = False) -> int:
    if name:
        known_agent(name)
    root = start.resolve()
    # Every folder below would be sandboxed with all of it in reach.
    cfg.refuse_broad(root)
    # A link (dangling too) is never written through: refused up front.
    cfg.refuse_link(root / cfg.CONFIG_NAME)
    exists = (root / cfg.CONFIG_NAME).exists()
    if interactive:
        return _init_interactive(root, name, exists)
    agent = known_agent(name or "claude")
    written = None
    if exists:
        added = cfg.add_agent(root, agent.name)
        print(
            f"agbox: {'added ' + agent.name + ' to' if added else 'kept'} "
            f"{cfg.CONFIG_NAME}"
        )
    else:
        written = cfg.create(root, agent.name)
        print(f"agbox: created {cfg.CONFIG_NAME}")
    # Only what init wrote whole is approved: a kept file (the agent may have
    # changed it) is asked about at the next start, as any change is.
    state = _write_generated(root, written)
    print(
        f"agbox: generated the sandbox files in {state}\n\n"
        "Next: check `security.hidden` and the other settings in "
        f"{cfg.CONFIG_NAME}, then\n"
        f"  agbox agent"
    )
    return 0


def init_global(name: str | None = None, interactive: bool = False) -> int:
    if name:
        known_agent(name)
    folder = cfg.global_dir()
    folder.mkdir(parents=True, exist_ok=True)
    exists = (folder / cfg.CONFIG_NAME).exists()
    if interactive:
        return _init_interactive(folder, name, exists, global_=True)
    if exists:
        print(f"agbox: kept {folder / cfg.CONFIG_NAME}")
        return 0
    written = cfg.create(folder, name or "claude")
    approval.approve_written(cfg.load(folder), written)
    print(
        f"agbox: created {folder / cfg.CONFIG_NAME}\n\n"
        f"Now `agbox` in any folder without its own {cfg.CONFIG_NAME} starts the "
        "agent there."
    )
    return 0


def _init_interactive(
    root: Path, name: str | None, exists: bool, global_: bool = False
) -> int:
    # Only here: the terminal UI and the wizard are not needed for anything else.
    from .. import tui, wizard

    ui = tui.Terminal()
    try:
        if exists and not ui.confirm(
            f"{cfg.CONFIG_NAME} already exists here. Start over and replace it?", False
        ):
            print(
                f"agbox: kept {cfg.CONFIG_NAME}; `agbox init {name or 'AGENT'} --yes` "
                "adds an agent to it"
            )
            return 0
        answers = wizard.run(
            root, ui, preselect=name, global_=global_, checks=docker.checks()
        )
        if answers is not None:
            _set_up_git(ui, answers, root.name)
    except (tui.AbortedError, KeyboardInterrupt):
        print("\nagbox: stopped; nothing was written")
        return 130
    if answers is None:
        print("agbox: nothing was written")
        return 0
    written = wizard.write(root, answers)
    try:
        if answers.agent_login == "host":
            for agent_name in answers.agents:
                _offer_token(ui, agent_name)
        tokens = [c for c in answers.git if c.token]
        if tokens and not global_:
            loaded = cfg.load(root)
            for name in dict.fromkeys(wizard.token_name(c.remote) for c in tokens):
                _offer_git_token(ui, loaded.auth[name])
            hosts = sorted({c.remote.repo.host for c in tokens if c.remote.repo})
            for host in hosts:
                if loaded.outbound == "strict" and not outbound.reaches(loaded, host):
                    ui.write(
                        f"   {host} is not on the outbound list: run "
                        f"{ui.accent(f'agbox allow {host}')} before the first start."
                    )
    except (tui.AbortedError, KeyboardInterrupt):
        ui.write()
    if global_:
        approval.approve_written(cfg.load(root), written)
        ui.done(f"wrote {root / cfg.CONFIG_NAME}")
        ui.write()
        ui.write(
            f"   Now {ui.accent('agbox')} in any folder without its own "
            f"{cfg.CONFIG_NAME} starts the agent there;"
        )
        ui.write(
            "   the first start builds the image (a minute or two), and you sign in "
            "once for all folders."
        )
        return 0
    _write_generated(root, written)
    ui.done(
        f"wrote {cfg.CONFIG_NAME}" + (" and .gitignore" if answers.gitignore else "")
    )
    ui.write()
    ui.write(
        f"   Start it with {ui.accent('agbox')}; the first start builds the image (a "
        "minute or two)."
    )
    ui.write(
        f"   Later: {ui.accent('agbox domains')} / {ui.accent('agbox allow DOMAIN')} "
        "for the internet,"
        f" {cfg.CONFIG_NAME} for the rest."
    )
    return 0


def _set_up_git(ui: tui.Terminal, answers: wizard.Answers, name: str) -> None:
    """`auth` and `git.access` from the git step's choices, each SSH key made
    ready in its agent first (a new one made, a key file added)."""
    from .. import wizard

    made: dict[wizard.SshChoice, str | None] = {}  # each key set up once
    for choice in answers.git:
        remote = choice.remote.name
        if choice.token:
            auth_name = wizard.token_name(choice.remote)
            answers.auth[auth_name] = {"token": cfg.TOKEN_STORED}
            answers.access[remote] = auth_name
            continue
        assert choice.ssh is not None
        if choice.ssh not in made:
            key = _set_up_ssh(ui, choice.ssh, name)
            made[choice.ssh] = None
            if key is not None:
                same = next(
                    (n for n, e in answers.auth.items() if e.get("ssh") == key.line),
                    None,
                )
                made[choice.ssh] = same or _auth_name(key, answers.auth)
                answers.auth[made[choice.ssh] or ""] = {"ssh": key.line}
        if made[choice.ssh] is not None:
            answers.access[remote] = made[choice.ssh] or ""


def _auth_name(key: sshkeys.PublicKey, taken: dict[str, dict[str, str]]) -> str:
    """An `auth` name for a key: its comment, made a name, unused."""
    base = re.sub(r"[^A-Za-z0-9_-]+", "-", key.comment.split("@")[0]).strip("-")
    base = base or "ssh-key"
    name, number = base, 2
    while name in taken:
        name, number = f"{base}-{number}", number + 1
    return name


def _set_up_ssh(
    ui: tui.Terminal, choice: wizard.SshChoice, name: str
) -> sshkeys.PublicKey | None:
    """Make the chosen key ready in its SSH agent: a new one made, a key
    file added. A failure leaves this key out and says so."""
    agent = choice.agent
    try:
        if choice.key is not None:
            key = choice.key
            if choice.key_file is not None and not sshkeys.add_to_agent(
                choice.key_file, agent
            ):
                raise AgboxError(f"ssh-add could not add {choice.key_file}")
        elif choice.new_file is None:
            title = f"agbox: {name}" + (
                f" ({choice.for_remote})" if choice.for_remote else ""
            )
            key = sshkeys.create_in_onepassword(title)
            ui.done("made a new SSH key in 1Password (your default vault)")
            ui.note(
                "1Password's SSH agent serves keys from your Personal/Private vault; "
                "for another vault, list it in 1Password's agent.toml."
            )
        else:
            path = choice.new_file
            ui.write(f"   Making {path}; a passphrase is asked for (recommended).")
            key = sshkeys.create_file(path, f"agbox {name}")
            try:
                added = sshkeys.add_to_agent(path, agent)
            except KeyboardInterrupt:
                ui.note(f"stopped; the new key {path} is kept, nothing else written")
                raise
            if not added:
                raise AgboxError(f"made {path}, but ssh-add could not add it")
            ui.done(f"made {path} and added it to your SSH agent")
    except AgboxError as error:
        ui.note(f"⚠ {error}; agbox.yaml gets no SSH key for it (add one to auth later)")
        return None
    if choice.key is None:
        ui.write(
            "   Its public key; add it on the host as a deploy key"
            + (f" of {choice.for_remote}" if choice.for_remote else "")
            + ", with write access:"
        )
        ui.write(f"   {ui.accent(key.line)} {key.comment}".rstrip())
    return key


def _offer_token(ui: tui.Terminal, agent_name: str) -> None:
    """Store the agent's token for `agent.login: host` now, if the user
    wants to and none is stored yet."""
    agent = known_agent(agent_name)
    if agent.credential is None or credentials.load(agent.name) is not None:
        return
    command = agent.command[0]
    if shutil.which(command) and ui.confirm(
        f"Run `{command} setup-token` now for {agent.title}'s token? "
        "(it opens your browser)",
        True,
    ):
        # From your home folder: the project's own settings (which the agent
        # can write) must not apply to it.
        subprocess.run([command, "setup-token"], check=False, cwd=Path.home())
    text = getpass.getpass(
        f"   › Paste {agent.title}'s token (not shown; empty: later): "
    )
    if not text.strip():
        ui.note(f"Before starting: {agent.credential.how_to_get}.")
        return
    try:
        credentials.store(agent.name, text)
    except AgboxError as error:
        ui.note(f"⚠ {error}; later: {agent.credential.how_to_get}")
        return
    ui.done(f"stored {agent.title}'s token on this machine")


def _offer_git_token(ui: tui.Terminal, entry: cfg.Auth) -> None:
    """Store a token entry's token now, if none is stored yet."""
    from .auth import ask_secret

    if credentials.load(entry.token_name) is not None:
        ui.done(f"the token of `{entry.name}` is stored already")
        return
    ui.write(f"   The token of `{entry.name}`, kept on this machine;")
    ui.write(f"   {gitrepos.HOW_TO_GET}.")
    secret = ask_secret(
        entry.name,
        lambda prompt: input(f"   › {prompt}"),
        lambda prompt: getpass.getpass(f"   › {prompt}"),
    )
    later = f"at the first start, or `agbox auth set {entry.name}`"
    if secret is None:
        ui.note(f"Later: {later}.")
        return
    try:
        credentials.store(entry.token_name, credentials.checked(secret))
    except AgboxError as error:
        ui.note(f"⚠ {error}; later: {later}")
        return
    ui.done(f"stored the token of `{entry.name}` on this machine")


def _write_generated(root: Path, written: str | None) -> Path:
    """Approve the agbox.yaml text init just wrote (`written`; None: init
    kept the file, nothing is approved; see approval.approve_written) and
    generate the files; returns where they went."""
    config = cfg.load(root)
    if written is not None:
        approval.approve_written(config, written)
    # No docker calls here: base image and network are resolved at the first start.
    base = _placeholder_base(config)
    for name in config.agents:
        agent = known_agent(name)
        text = generate.dockerfile(config, agent, base)[0] if base else None
        generate.write_all(config, agent, dockerfile_text=text, networks=[])
    return config.state_dir


def _placeholder_base(config: cfg.Config) -> str | None:
    """The base image if known without docker; else the Dockerfile waits."""
    if not config.image:
        return docker.DEFAULT_IMAGE
    if config.image.startswith(("service:", ".", "~", "/")):
        return None
    return config.image
