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
    personal,
    progress,
    projects,
)
from .. import config as cfg
from ..errors import AgboxError
from . import (
    auth,
    domains,
    egresslog,
    folders,
    gitview,
    initialization,
    mcplog,
    my,
    sandbox,
    ssh,
    sshconnect,
    token,
)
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
    mine = args.command == "my"
    if mine:  # any command, in your personal sandbox's folder
        if args.directory:
            parser.error("`agbox my` has a folder of its own: leave out -C")
        args = parser.parse_args(args.words)
        if args.command == "my" or args.directory:
            parser.error("`agbox my` takes one of the other commands")
        if args.verbose:
            os.environ[progress.VARIABLE] = "1"
    if not args.command:  # `agbox` alone: start the agent
        args.command, args.agent = "agent", None
    if passthrough and args.command not in ("agent", "resume"):
        parser.error("arguments after -- are only for `agbox agent` and `agbox resume`")

    if mine:
        start = personal.folder()
    else:
        start = Path(args.directory) if args.directory else Path.cwd()
        if not start.is_dir():
            parser.error(f"-C {args.directory}: no such folder")
    workspace_cli.started_in = start.resolve()
    workspace_cli.agbox = "agbox my" if mine else "agbox"
    try:
        if mine:
            new = not personal.exists()
            code = my.ready(sys.stdin.isatty() and sys.stdout.isatty())
            if code or (new and args.command == "init"):
                return code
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
            code = initialization.init(start, args.agent, interactive)
            if code != initialization.AGENT_NEXT:
                return code
            args.command = "agent"  # the choice to let it set the folder up
        if args.command == "agent" and terminal and not cfg.has_settings(start):
            # A first start: set the folder up, then go on.
            print(f"agbox: no {cfg.CONFIG_NAME} here yet; let's set one up")
            code = initialization.init(start, args.agent, interactive=True)
            if code != initialization.AGENT_NEXT and (
                code or not cfg.has_settings(start)
            ):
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
            remotes = projects.remotes(config)
            for line in approval.pin_changes(
                config, approval.remotes_text(config, remotes)
            ):
                print(f"agbox: approving: {approval.shown(line)}")
            approval.approve(config, remotes=remotes)
            if (
                config.image
                or config.services
                or any(project.services for project in config.projects)
            ):
                docker.require_docker()
                buildguard.save(approval.store(config), buildguard.inputs(config))
            print(
                "agbox: approved the current settings and what the image is "
                f"built from ({approval.store(config)})"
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
        if args.command == "egress-log":
            if args.clear:
                return egresslog.clear(config)
            return egresslog.show(config, args.last, args.json)
        if args.command == "mcp-log":
            if args.clear:
                return mcplog.clear(config)
            return mcplog.show(config, args.server, args.last, args.json)
        if args.command == "reset":
            return sandbox.reset(config, args.everything, args.yes, args.delete_folders)
        if args.command == "add-project":
            return projects_cli.add(
                config, args.path, args.name, args.services, args.yes, terminal
            )
        if args.command == "projects":
            return projects_cli.show(config)
        if args.command == "folders":
            return folders.show(config, args.at)
        if args.command == "pull":
            return workspace_cli.pull(config, args.prune, args.yes)
        if args.command == "git":
            return gitview.show(config, terminal)
        if args.command == "push":
            return workspace_cli.push(config, args.force)
        if args.command == "enable":
            return ssh.enable(config, args.ssh_mode, terminal)
        if args.command == "disable":
            return ssh.disable(config)
        agent = sandbox.agent_for(config, args.agent)
        if args.command == "install":
            return sandbox.install(config, agent)
        if args.command == "upgrade":
            return sandbox.upgrade(config, agent)
        if args.command in ("bash", "shell"):
            return sandbox.bash(config, agent, new=args.new)
        if args.command == "stop":
            return ssh.stop(config)
        if args.command == "resume":
            return sandbox.run(
                config,
                agent,
                agent.command + agent.resume + passthrough,
                verify=not passthrough,
            )
        return sandbox.run(
            config,
            agent,
            agent.command + passthrough,
            analyse=not passthrough,
            verify=not passthrough,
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
