# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs one agbox command and turns its problems into messages."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from .. import (
    approval,
    buildguard,
    docker,
    generate,
    gitguard,
    hiddenguard,
    progress,
    projects,
)
from .. import config as cfg
from ..errors import AgboxError
from . import auth, domains, initialization, sandbox, ssh, sshconnect, token
from . import projects as projects_cli
from . import workspace as workspace_cli
from .parser import build_parser, split_passthrough


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        _instance_from_command(sys.argv[0])
    argv, passthrough = split_passthrough(list(sys.argv[1:] if argv is None else argv))
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.verbose:  # read by progress, wherever agbox is in a start
        os.environ[progress.VARIABLE] = "1"
    if not args.command:  # `agbox` alone: start the agent
        args.command, args.agent = "agent", None
    if passthrough and args.command != "agent":
        parser.error("arguments after -- are only for `agbox agent`")

    start = Path(args.directory) if args.directory else Path.cwd()
    if not start.is_dir():
        parser.error(f"-C {args.directory}: no such folder")
    workspace_cli.started_in = start.resolve()
    try:
        if args.command == "ssh-connect":  # stdout is the SSH connection
            return sshconnect.command(args.name)
        if args.command == "token":  # yours, for every folder: needs none
            return token.command(args.words, start)
        if args.command == "auth":
            return auth.command(args.words, start)
        terminal = sys.stdin.isatty() and sys.stdout.isatty()
        if args.command == "init":
            interactive = not args.yes and terminal
            if args.global_:
                return initialization.init_global(args.agent, interactive)
            return initialization.init(start, args.agent, interactive)
        if args.command == "agent" and terminal and not cfg.has_settings(start):
            # A first start: set the folder up, then go on.
            print(f"agbox: no {cfg.CONFIG_NAME} here yet; let's set one up")
            code = initialization.init(start, args.agent, interactive=True)
            if code or not cfg.has_settings(start):
                return code
        if args.command == "remove-project":  # works where loading fails
            return projects_cli.remove(
                cfg.find_root(start), args.name, args.yes, terminal
            )
        config = cfg.find(start)
        if config.is_global:
            print(
                f"agbox: no {cfg.CONFIG_NAME} in this folder; using your global "
                "settings "
                f"({config.settings_file})",
                file=sys.stderr,
            )
        if args.command == "approve":
            for line in gitguard.unapproved(config, approval.store(config)):
                print(f"agbox: approving what git would run: {line}")
            for risk in approval.risks(config.texts.get(cfg.OVERRIDE_NAME)):
                print(
                    f"agbox: warning: {config.local_name} takes a protection away: "
                    + approval.shown(risk)
                )
            remotes = projects.remotes(config)
            for line in approval.pin_changes(
                config, approval.remotes_text(config, remotes)
            ):
                print(f"agbox: approving: {approval.shown(line)}")
            approval.approve(config, remotes=remotes)
            files, dirs, replaced = generate.covered(config)
            hiddenguard.save(config, approval.store(config), [*files, *dirs, *replaced])
            if (
                config.image
                or config.services
                or any(project.services for project in config.projects)
            ):
                docker.require_docker()
                buildguard.save(approval.store(config), buildguard.inputs(config))
            print(
                "agbox: approved the current settings, what the image is built "
                f"from and what git in this folder runs ({approval.store(config)})"
            )
            return 0
        if args.command in ("allow", "deny"):
            return domains.change(
                config, args.domains, args.command == "allow", args.global_
            )
        if args.command == "domains":
            return domains.show(config)
        if args.command == "blocked":
            return domains.blocked(config)
        if args.command == "reset":
            return sandbox.reset(config, args.everything, args.yes)
        if args.command == "add-project":
            return projects_cli.add(
                config, args.path, args.name, args.services, args.yes, terminal
            )
        if args.command == "projects":
            return projects_cli.show(config)
        if args.command == "fetch":
            return workspace_cli.fetch(config, args.prune)
        if args.command == "sync":
            return workspace_cli.sync(config, args.what)
        if args.command == "enable":
            return ssh.enable(config, args.ssh_mode, terminal)
        if args.command == "disable":
            return ssh.disable(config)
        agent = sandbox.agent_for(config, args.agent)
        if args.command == "install":
            return sandbox.install(config, agent)
        if args.command in ("bash", "shell"):
            return sandbox.bash(config, agent, new=args.new)
        if args.command == "stop":
            return ssh.stop(config)
        return sandbox.run(
            config, agent, agent.command + passthrough, analyse=not passthrough
        )
    except AgboxError as error:
        print(f"agbox: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


def _instance_from_command(command: str) -> None:
    """A second install's command (pipx's `--suffix=-dev` names it
    `agbox-dev`) is its own instance, unless AGBOX_INSTANCE says which."""
    found = re.fullmatch(
        r"(?:agbox|agentic-sandboxes)-([a-z0-9]{1,16})", Path(command).name
    )
    if found and not os.environ.get(cfg.INSTANCE_VARIABLE):
        os.environ[cfg.INSTANCE_VARIABLE] = found.group(1)
