# SPDX-License-Identifier: GPL-3.0-or-later
"""`agbox init`: settings for a folder, or your global ones."""

from __future__ import annotations

import getpass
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
    exists = (root / cfg.CONFIG_NAME).exists()
    if interactive:
        return _init_interactive(root, name, exists)
    agent = known_agent(name or "claude")
    if exists:
        added = cfg.add_agent(root, agent.name)
        print(
            f"agbox: {'added ' + agent.name + ' to' if added else 'kept'} "
            f"{cfg.CONFIG_NAME}"
        )
    else:
        cfg.create(root, agent.name)
        print(f"agbox: created {cfg.CONFIG_NAME}")
    state = _write_generated(root)
    print(
        f"agbox: generated the sandbox files in {state}\n\n"
        f"Next: check `hidden` and the other settings in {cfg.CONFIG_NAME}, then\n"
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
    cfg.create(folder, name or "claude")
    approval.approve(cfg.load(folder))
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
        if answers is not None and answers.ssh is not None:
            _set_up_ssh(ui, answers, answers.ssh, root.name)
    except (tui.AbortedError, KeyboardInterrupt):
        print("\nagbox: stopped; nothing was written")
        return 130
    if answers is None:
        print("agbox: nothing was written")
        return 0
    wizard.write(root, answers)
    try:
        if answers.agent_login == "host":
            for agent_name in answers.agents:
                _offer_token(ui, agent_name)
        if answers.git_tokens and not global_:
            written = cfg.load(root)
            for remote in answers.git_tokens:
                _offer_git_token(ui, written, remote)
            hosts = sorted({r.repo.host for r in answers.git_tokens if r.repo})
            for host in hosts:
                if written.outbound == "strict" and not outbound.reaches(written, host):
                    ui.write(
                        f"   {host} is not on the outbound list: run "
                        f"{ui.accent(f'agbox allow {host}')} before the first start."
                    )
    except (tui.AbortedError, KeyboardInterrupt):
        ui.write()
    if global_:
        approval.approve(cfg.load(root))  # written by you just now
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
    _write_generated(root)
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


def _set_up_ssh(
    ui: tui.Terminal, answers: wizard.Answers, choice: wizard.SshChoice, name: str
) -> None:
    """Make the chosen key ready in its SSH agent and list it in the answers:
    a new one made, a key file added. A failure leaves SSH out and says so."""
    agent = choice.agent
    try:
        if choice.key is not None:
            key = choice.key
            if choice.key_file is not None and not sshkeys.add_to_agent(
                choice.key_file, agent
            ):
                raise AgboxError(f"ssh-add could not add {choice.key_file}")
        elif choice.new_file is None:
            key = sshkeys.create_in_onepassword(f"agbox: {name}")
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
        ui.note(f"⚠ {error}; agbox.yaml gets no SSH key (set ssh_agent later)")
        answers.ssh = None
        return
    answers.ssh_agent = [key.line]
    if not agent.usual:  # not the agent ssh here uses by itself
        answers.ssh_agent_socket = (
            "SSH_AUTH_SOCK" if agent.from_env else _home_relative(agent.socket)
        )
    if choice.key is None:
        ui.write("   Its public key; add it where the agent should push:")
        ui.write(f"   {ui.accent(key.line)} {key.comment}".rstrip())


def _offer_token(ui: tui.Terminal, agent_name: str) -> None:
    """Store the agent's token for `agent_login: host` now, if the user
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


def _offer_git_token(
    ui: tui.Terminal, config: cfg.Config, remote: gitrepos.Remote
) -> None:
    """Store a remote's token now, if none is stored yet."""
    from .token import ask_git_secret

    assert remote.repo is not None
    name = gitrepos.token_name(config.folder_id, remote.repo)
    what = f"{remote.name} ({remote.shown})"
    if credentials.load(name) is not None:
        ui.done(f"a git token for {what} is stored already")
        return
    ui.write(f"   A token for {what}, kept on this machine;")
    ui.write(f"   {gitrepos.HOW_TO_GET}.")
    secret = ask_git_secret(
        remote.repo.host,
        lambda prompt: input(f"   › {prompt}"),
        lambda prompt: getpass.getpass(f"   › {prompt}"),
    )
    later = f"`agbox token set git {remote.name}`"
    if secret is None:
        ui.note(f"Later: {later}.")
        return
    try:
        credentials.store(name, credentials.checked(secret))
    except AgboxError as error:
        ui.note(f"⚠ {error}; later: {later}")
        return
    ui.done(f"stored the git token for {what} on this machine")


def _home_relative(path: Path) -> str:
    """`~/…` for a path in your home folder, so agbox.yaml names no user."""
    try:
        return "~/" + path.relative_to(Path.home()).as_posix()
    except ValueError:
        return str(path)


def _write_generated(root: Path) -> Path:
    """Approve the settings just written and generate the files; returns
    where they went."""
    config = cfg.load(root)
    approval.approve(config)  # written by you just now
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
