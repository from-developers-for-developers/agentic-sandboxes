# SPDX-License-Identifier: GPL-3.0-or-later
"""The command line: commands, their arguments and help.

agbox                        start the default agent here (as `agbox agent`)
agbox -v …                   also say each step and the docker commands run
agbox init [AGENT] [--yes]   set up a sandbox here (asks; --yes: defaults)
agbox init --global          your default sandbox, for folders without their own
agbox my [COMMAND …]         your personal sandbox, for no project: any command
                             there (none: start the agent; the first time, set up)
agbox install [AGENT]        build the sandbox image
agbox upgrade [AGENT]        get the agent's latest version into the image now
agbox agent [AGENT] [-- …]   start the agent in its sandbox
agbox resume [AGENT] [-- …]  the same, going on with its last session here
agbox bash [AGENT] [--new]   a shell in the running sandbox, or a new one
agbox approve                accept changed sandbox settings
agbox allow DOMAIN… [--global]  let strict sandboxes reach it (applies at once)
agbox deny DOMAIN… [--global]   take it off the outbound list (applies at once)
agbox domains                the outbound list in effect here
agbox blocked                what running sandboxes were refused
agbox egress-log             where strict sandboxes' connections went, and bytes sent
agbox mcp-log                the agent's calls to remote MCP servers (security.mcp_log)
agbox reset [--all] [--yes]  stop this folder's sandboxes, remove its image and files
agbox pull                   the agent's commits, as agbox/<branch> here, and its files
                             of sandbox.copy and .agbox/shared (asks before
                             storing them)
agbox git                    look through the agent's branches and commits; check one
                             out, or take it as your own branch
agbox push                   your commits, sandbox.copy and .agbox/shared into the
                             sandbox's clone
agbox token [set|setup|clear] [AGENT]  the agent's token, kept on this machine
agbox enable ssh [--app-login|--gateway]  let SSH apps (desktop apps) use it
agbox disable ssh            stop that
agbox stop                   stop the sandbox SSH apps use here
agbox auth [set|clear NAME]  the credentials of auth: in your settings
agbox auth show NAME         the password the proxy made for a new test user
agbox auth 1password [set|clear]  the service account op:// tokens are read with
agbox add-project [PATH]     add another project to this sandbox (asks)
agbox remove-project NAME    take an added project out
agbox projects               the projects added to this sandbox
agbox folders [AT]           where the sandbox's own folders are on this machine
"""

from __future__ import annotations

import argparse

from .. import __version__
from .. import config as cfg
from ..agents import AGENTS

VERBOSE_HELP = (
    "say what agbox is doing: each step with the time it took, and the docker "
    "commands it runs (also AGBOX_VERBOSE=1)"
)


def _count(text: str) -> int:
    number = int(text)
    if number < 0:
        raise ValueError(text)
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agbox",
        description=(
            "Keep your coding agent contained: "
            "an isolated Docker sandbox for any folder."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"agentic-sandboxes {__version__}"
    )
    parser.add_argument(
        "-C", dest="directory", metavar="DIR", help="run as if started in DIR"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help=VERBOSE_HELP)
    # Also after the command (`agbox agent -v`), without undoing one before it.
    verbose = argparse.ArgumentParser(add_help=False)
    verbose.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        default=argparse.SUPPRESS,
        help=VERBOSE_HELP,
    )
    commands = parser.add_subparsers(dest="command", metavar="command")
    for name, text in (
        ("init", "create agbox.yaml and the sandbox files in this folder"),
        ("install", "build (or rebuild) the sandbox image"),
        (
            "upgrade",
            "rebuild the sandbox image with the agent's latest version now "
            "(a start does so by itself unless agent.upgrade is false)",
        ),
        ("agent", "start the agent in its sandbox; arguments after -- go to the agent"),
        (
            "resume",
            "start the agent where its last session in this folder ended; "
            "arguments after -- go to the agent",
        ),
        (
            "bash",
            "a shell in the agent's running sandbox, or in a new one if none runs "
            "(alias: shell)",
        ),
        ("approve", "accept the current sandbox settings after reviewing a change"),
        (
            "allow",
            "let strict sandboxes connect to these domains (and their subdomains); "
            "applies at once",
        ),
        ("deny", "take these domains off the outbound list; applies at once"),
        ("domains", "the outbound list in effect for this folder"),
        (
            "pull",
            "from the sandbox: what the agent changed in sandbox.copy and "
            ".agbox/shared (shown, and stored here once you agree), and its "
            "branches as agbox/<branch> "
            "(an added project's under agbox-<this folder>-<hash>/), never your "
            "branches or tags",
        ),
        (
            "push",
            "into the sandbox: your commits (as host/<branch>), sandbox.copy and "
            ".agbox/shared, "
            "but for what the agent changed there since",
        ),
        (
            "git",
            "look through the branches and commits the agent made in the sandbox, "
            "with the arrow keys: check a branch out here, or make or update your "
            "own branch of its name with it",
        ),
        ("blocked", "domains the running sandboxes tried to reach and were refused"),
        (
            "egress-log",
            "where the connections of this folder's strict sandboxes went, and how "
            "much was sent and received; never what",
        ),
        (
            "mcp-log",
            "the agent's calls to remote MCP servers in this folder's sandboxes, "
            "once security.mcp_log is short or full",
        ),
        (
            "reset",
            "stop this folder's sandboxes and remove its image, network and "
            "generated files, so the next start builds afresh (asks first)",
        ),
        (
            "token",
            "the agent's token (Claude: a subscription token or an API key), "
            "kept on this machine for the sandbox's proxy to add; `set` reads it "
            "from the terminal or stdin, `setup` signs in in a throwaway "
            "container of the sandbox image and stores the token it prints",
        ),
        (
            "auth",
            "the tokens of auth: in your settings: whether each is stored; "
            "`set NAME` stores one; "
            "`1password set` a 1Password service account to read op:// with",
        ),
        (
            "enable",
            "let apps that work over SSH (Claude's and Codex's desktop apps) use this "
            "folder's sandbox, as host agbox-<folder>",
        ),
        ("disable", "no longer let SSH apps use this folder's sandbox"),
        ("stop", "stop the sandbox SSH apps use here (it keeps running otherwise)"),
        (
            "add-project",
            "add another project to this sandbox, mounted at its own path with "
            "the same protections (writes sandbox.projects; asks)",
        ),
        ("remove-project", "take an added project out of this sandbox"),
        ("projects", "the projects added to this sandbox, and their services"),
        (
            "folders",
            "where the sandbox's own folders (sandbox.folders) are on this machine",
        ),
    ):
        sub = commands.add_parser(
            name,
            help=text,
            description=text,
            aliases=["shell"] if name == "bash" else [],
            parents=[verbose],
        )
        if name == "init":
            sub.add_argument(
                "--yes", "-y", action="store_true", help="don't ask; use the defaults"
            )
            sub.add_argument(
                "--global",
                dest="global_",
                action="store_true",
                help=f"your default settings, in {cfg.global_dir()}, "
                "for every folder without its own",
            )
        if name == "reset":
            sub.add_argument(
                "--all",
                dest="everything",
                action="store_true",
                help="also the agents' homes (settings, history) and the approved "
                "settings: like a first start",
            )
            sub.add_argument("--yes", "-y", action="store_true", help="don't ask")
            sub.add_argument(
                "--delete-folders",
                action="store_true",
                help="with --all: also the sandbox's own folders (sandbox.folders), "
                "which --yes alone keeps",
            )
        if name == "folders":
            sub.add_argument(
                "at", nargs="?", help="print the path of this one alone (its `at`)"
            )
        if name == "egress-log":
            sub.add_argument(
                "--last",
                type=_count,
                metavar="N",
                help="the last N connections, one a line, not the totals (0: all)",
            )
            sub.add_argument(
                "--json", action="store_true", help="each connection, in JSON"
            )
            sub.add_argument(
                "--clear", action="store_true", help="remove the log instead"
            )
        if name == "mcp-log":
            sub.add_argument("--server", metavar="NAME", help="this server's only")
            sub.add_argument(
                "--last",
                type=_count,
                default=50,
                metavar="N",
                help="how many calls to show (default: 50; 0: all)",
            )
            sub.add_argument(
                "--json", action="store_true", help="each entry as logged, in JSON"
            )
            sub.add_argument(
                "--clear", action="store_true", help="remove the log instead"
            )
        if name == "pull":
            sub.add_argument(
                "--yes",
                "-y",
                action="store_true",
                help="store the files without asking (what the agent deleted stays)",
            )
            sub.add_argument(
                "--prune",
                action="store_true",
                help="also remove agbox/<branch> (and an added project's) for "
                "branches the sandbox no "
                "longer has",
            )
        if name == "add-project":
            sub.add_argument("path", nargs="?", help="its folder")
            sub.add_argument("--name", help="its name here (default: its folder's)")
            sub.add_argument(
                "--services",
                type=lambda text: [s for s in text.split(",") if s],
                help="its compose services the sandbox may reach, comma-separated",
            )
            sub.add_argument("--yes", "-y", action="store_true", help="don't ask")
        if name == "remove-project":
            sub.add_argument("name", help="the project's name here")
            sub.add_argument("--yes", "-y", action="store_true", help="don't ask")
        if name == "push":
            sub.add_argument(
                "--force",
                action="store_true",
                help="replace what the agent changed in sandbox.copy and "
                ".agbox/shared too",
            )
        if name in ("allow", "deny"):
            sub.add_argument("domains", nargs="+", metavar="DOMAIN")
            sub.add_argument(
                "--global",
                dest="global_",
                action="store_true",
                help="for every folder, not only this one",
            )
        elif name == "token":
            sub.add_argument(
                "words",
                nargs="*",
                metavar="[set|setup|clear] [AGENT]",
                help="nothing: whether it is stored; set, set up or clear the "
                "agent's token "
                f"(one of {', '.join(AGENTS)}; default claude)",
            )
        elif name == "auth":
            sub.add_argument(
                "words",
                nargs="*",
                metavar="[set|clear NAME | 1password [set|clear]]",
                help="nothing: each credential; set or clear a token entry's token; "
                "1password: the service account op:// tokens are read with",
            )
        elif name in ("enable", "disable"):
            sub.add_argument("what", choices=["ssh"], help="what to turn on or off")
            if name == "enable":
                how = sub.add_mutually_exclusive_group()
                how.add_argument(
                    f"--{cfg.SSH_APP_LOGIN}",
                    dest="ssh_mode",
                    action="store_const",
                    const=cfg.SSH_APP_LOGIN,
                    help="the app's own login goes into the sandbox (readable "
                    "there until it expires); nothing extra to install",
                )
                how.add_argument(
                    f"--{cfg.SSH_GATEWAY}",
                    dest="ssh_mode",
                    action="store_const",
                    const=cfg.SSH_GATEWAY,
                    help="a gateway on this machine swaps the app's login for the "
                    "placeholder (fetches paramiko once)",
                )
        elif name not in (
            "approve",
            "domains",
            "blocked",
            "reset",
            "auth",
            "pull",
            "push",
            "git",
            "add-project",
            "remove-project",
            "projects",
            "folders",
        ):
            sub.add_argument("agent", nargs="?", help=f"one of: {', '.join(AGENTS)}")
        if name == "bash":
            sub.add_argument(
                "--new",
                action="store_true",
                help="always start a new sandbox container",
            )
    text = (
        "your personal sandbox, linked to no project: any agbox command in its "
        f"folder (~/.{cfg.app_name()}/my), from anywhere; none starts the agent, "
        "and sets the sandbox up the first time"
    )
    mine = commands.add_parser("my", help=text, description=text, parents=[verbose])
    mine.add_argument(
        "words",
        nargs=argparse.REMAINDER,
        metavar="[COMMAND …]",
        help="resume, pull, push, bash, allow DOMAIN, …",
    )
    # Run by your ssh for each connection to an agbox-* host, not by you.
    connect = commands.add_parser("ssh-connect")
    connect.add_argument("name")
    return parser


def split_passthrough(argv: list[str]) -> tuple[list[str], list[str]]:
    """agbox's own arguments, and those after `--` for the agent."""
    if "--" not in argv:
        return argv, []
    cut = argv.index("--")
    return argv[:cut], argv[cut + 1 :]
