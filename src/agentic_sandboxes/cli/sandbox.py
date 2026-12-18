# SPDX-License-Identifier: GPL-3.0-or-later
"""Building the sandbox image and starting the agent, or a shell, in it."""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from .. import (
    access,
    approval,
    auth,
    buildguard,
    credentials,
    docker,
    generate,
    gitguard,
    gitrepos,
    hidden,
    hiddenguard,
    outbound,
    progress,
    projects,
    proposal,
    selfanalysis,
    sessionrequests,
    sshhost,
    sshkeys,
    startlock,
    workspace,
)
from .. import config as cfg
from ..agents import AGENTS, Agent
from ..errors import AgboxError
from . import proposals
from . import workspace as workspace_cli


@hidden.snapshotted
def install(config: cfg.Config, agent: Agent) -> int:
    docker.require_docker()
    generate.check_spellings(config)
    approval.check(config)
    buildguard.check(config, approval.store(config))
    return _build(config, agent)


def ssh_client_key(config: cfg.Config) -> str | None:
    """The public key for the sandbox's sshd (`agbox enable ssh --app-login`)."""
    if config.ssh != cfg.SSH_APP_LOGIN:
        return None
    return sshhost.client_public_key()


def handed_over(config: cfg.Config, agent: Agent) -> dict[str, str | None]:
    """The tokens a start gives the sandbox, as stored now (to tell a running
    sandbox's from them: never shown or written as they are). A 1Password
    token counts by its reference, not read: reading asks for an approval
    each time, and a value changed in 1Password is the next start's."""
    given: dict[str, str | None] = {"agent": _token(config, agent)}
    for entry in access.used(config):
        if entry.op is not None:
            given[f"auth.{entry.name}"] = f"{entry.op} {entry.op_user}"
        elif entry.token:
            given[f"auth.{entry.name}"] = auth.token(entry)
    return given


def _build(config: cfg.Config, agent: Agent) -> int:
    base, text, _, _ = _recipe(config, agent, build=True)
    networks = [
        n
        for n in (
            docker.resolve_network(config),
            docker.services_network(config) if config.service_names else None,
        )
        if n
    ]
    compose = generate.write_all(
        config,
        agent,
        dockerfile_text=text,
        networks=networks,
        ssh_client_key=ssh_client_key(config),
        # No gateways: the services network may not exist before the first
        # start, and prepare() writes the file the sandbox runs from.
    )
    print(f"agbox: building {generate.image_name(config, agent)} on {base}", flush=True)
    return _compose(config, compose, ["build", agent.name])


def _recipe(
    config: cfg.Config, agent: Agent, build: bool
) -> tuple[str, str, str, dict[str, str]]:
    """(base, Dockerfile text, recipe hash, host values) as the image should be now."""
    base = docker.resolve_base(config, build=build)
    values = cfg.read_host_values(config)
    text, digest = generate.dockerfile(
        config, agent, base, docker.image_id(base), values
    )
    return base, text, digest, values


def _outdated(config: cfg.Config, agent: Agent) -> str | None:
    """Why the sandbox image must be rebuilt, or None when it is up to date."""
    labels = docker.image_labels(generate.image_name(config, agent))
    if labels is None:
        return "no sandbox image yet"
    if labels.get("agbox.image-format") != generate.IMAGE_FORMAT:
        return "the image was built by an older agbox"
    if not (config.state_dir / f"{agent.name}.Dockerfile").is_file():
        return "agbox keeps its generated files outside the folder now"
    base, _, digest, values = _recipe(config, agent, build=False)
    if labels.get("agbox.recipe") == digest:
        return None
    changed = [
        f"{name} {labels.get('agbox.value.' + name) or '(none)'} -> {value}"
        for name, value in values.items()
        if labels.get("agbox.value." + name) != value
    ]
    if changed:
        return ", ".join(changed)
    if labels.get("agbox.base-id") != (docker.image_id(base) or ""):
        return f"the base image {base} changed"
    return f"the image recipe changed ({cfg.CONFIG_NAME} or agbox)"


@hidden.snapshotted
def prepare(config: cfg.Config, agent: Agent) -> Path:
    """Everything before a sandbox starts: approved settings, an up-to-date
    image, services connected, files generated. Returns the compose file."""
    docker.require_docker()
    # Before anything a refusal would waste: approval, a token, an image build.
    with progress.step("checking the spellings of hidden names"):
        generate.check_spellings(config)
    with progress.step("checking the settings are approved"):
        # Read once: what is approved is what the sandbox gets.
        remotes = projects.remotes(config)
        for problem in projects.unreadable(config):
            print(f"agbox: warning: {approval.shown(problem)}", file=sys.stderr)
        approval.check(config, remotes=remotes)
    with progress.step("checking what git in this folder runs"):
        gitguard.check(config, approval.store(config))
    with progress.step("checking what the image is built from"):
        buildguard.check(config, approval.store(config))
    with progress.step("checking hidden files stay hidden"):
        files, dirs, replaced = generate.covered(config)
        hiddenguard.check(config, approval.store(config), [*files, *dirs, *replaced])
    # Before a build: a missing token stops the start at once.
    with progress.step("getting the tokens and keys the sandbox uses"):
        token = _token(config, agent)
        _read_ahead(config, agent.name)
        git = _git(config, remotes)
        api_tokens = _api_tokens(config, agent.name)
    with progress.step("checking the sandbox image is up to date"):
        reason = _outdated(config, agent)
    if reason:
        print(
            f"agbox: rebuilding the sandbox image: {reason}",
            file=sys.stderr,
            flush=True,
        )
        with progress.step("rebuilding the sandbox image"):
            if _build(config, agent) != 0:
                raise AgboxError("the rebuild failed; see the output above")
    outbound.publish(config)  # picks up changed defaults too
    project = generate.project_name(config)
    with progress.step("connecting the sandbox's networks"):
        networks = [
            n
            for n in (
                docker.resolve_network(config),
                docker.connect_services(config, project),
            )
            if n
        ]
        gateways = docker.network_gateways(networks)
    with progress.step("writing the sandbox's files"):
        # Regenerated every time, so newly matching hidden paths are covered.
        compose = generate.write_all(
            config,
            agent,
            dockerfile_text=None,
            networks=networks,
            gateways=gateways,
            memory=docker.memory_total(),
            token=token,
            git=git,
            ssh_client_key=ssh_client_key(config),
            api_tokens=api_tokens,
        )
        files, dirs, replaced = generate.covered(config)
        hiddenguard.save(config, approval.store(config), [*files, *dirs, *replaced])
    if workspace.isolated(config):
        with progress.step("bringing the sandbox's clone up to date"):
            workspace_cli.fill(config, agent)
    with progress.step("looking for what weakens the sandbox"):
        warnings = [
            *generate.warnings(config, git),
            *docker.exposure_warnings(
                networks, project, config.root, [*files, *dirs, *replaced]
            ),
            *docker.desktop_warnings(git.agent_socket if git is not None else None),
        ]
    for warning in warnings:
        print(f"agbox: warning: {approval.shown(warning)}", file=sys.stderr)
    return compose


def _token(config: cfg.Config, agent: Agent) -> str | None:
    """The agent's stored token, with `agent.login: host`."""
    if not config.login_on_host or agent.credential is None:
        return None
    token = credentials.load(agent.name)
    if token is None:
        raise AgboxError(
            f"`agent.login: host` needs {agent.title}'s token, and none is "
            f"stored: {agent.credential.how_to_get}"
        )
    return token


def _git(config: cfg.Config, remotes: list[gitrepos.Remote]) -> access.Setup:
    """What the folder's remotes get in the sandbox, worked out on this
    machine at each start (see access.py). A token not stored yet is asked
    for in a terminal; an SSH key in no agent can be added to yours. Stops
    when what `git.access` needs can't be had."""
    strict = config.outbound == "strict"
    tokens: dict[str, str] = {}
    for entry in access.used(config):
        if entry.token:
            tokens[entry.name] = auth.token(entry) or _ask_token(
                entry, gitrepos.HOW_TO_GET
            )
    git = access.plan(
        config,
        remotes,
        lambda entry: tokens[entry.name],
        reachable=lambda host: not strict or outbound.reaches(config, host),
    )
    for route in git.tokens:
        if strict and not outbound.reaches(config, route.host):
            raise AgboxError(
                f"git.access gives a token for {route.text}, but {route.host} is "
                f"not on this sandbox's outbound list: run `agbox allow "
                f"{route.host}` on this machine"
            )
    git.ssh_keys = [auth.ssh_key(config.auth[name], config) for name in git.keys]
    if any(key.public for key in git.ssh_keys):
        found = auth.find_agent(git.ssh_keys)
        if found.missing and _add_to_agent(found.missing):
            found = auth.find_agent(git.ssh_keys)
        if found.socket is None:
            raise AgboxError(auth.explain(found))
        git.agent_socket = found.socket
    for name in git.unknown_hosts:
        print(
            f"agbox: warning: your known_hosts has no key for {approval.shown(name)}, "
            "so ssh in "
            "the sandbox will refuse it; connect to it once on this machine "
            "(`git fetch`), then start again",
            file=sys.stderr,
        )
    return git


def _read_ahead(config: cfg.Config, agent: str) -> None:
    """The 1Password tokens _git and _api_tokens take, read in one go: each
    read alone signs in to 1Password anew. No MCP server's when a strict
    outbound list refuses one of their hosts: _api_tokens stops there, and
    reads none after it."""
    entries = [entry for entry in access.used(config) if entry.token]
    apis = config.api(agent).values()
    if config.outbound != "strict" or all(
        outbound.reaches(config, api.host) for api in apis
    ):
        entries += [config.auth[api.auth] for api in apis]
    auth.read_ahead(entries)


def _api_tokens(config: cfg.Config, agent: str) -> list[str]:
    """The stored "user:token" of each host remote MCP servers' `auth:` gives
    the agent a token (config.api), in order; one not stored yet is asked for in a
    terminal. Stops when a host is off a strict outbound list: the proxy
    would refuse every call."""
    secrets = []
    for api in config.api(agent).values():
        if config.outbound == "strict" and not outbound.reaches(config, api.host):
            raise AgboxError(
                f"an MCP server gets a token for {api.host}, which is not on this "
                f"sandbox's outbound list: run `agbox allow {api.host}` on this "
                "machine"
            )
        entry = config.auth[api.auth]
        secrets.append(auth.token(entry) or _ask_token(entry, auth.MCP_HOW_TO_GET))
    return secrets


def _ask_token(entry: cfg.Auth, hint: str) -> str:
    """A token entry's secret, asked for now in a terminal and stored."""
    from .auth import ask_secret

    if not sys.stdin.isatty():
        raise AgboxError(
            f"auth: `{entry.name}` needs its token, and none is stored: run "
            f"`agbox auth set {entry.name}` on this machine"
        )
    print(f"agbox: auth `{entry.name}` has no token stored yet: {hint}")
    secret = ask_secret(entry.name)
    if secret is None:
        raise AgboxError(f"not started: no token for auth `{entry.name}`")
    credentials.store(entry.token_name, credentials.checked(secret))
    print(f"agbox: stored the token of `{entry.name}` on this machine")
    return secret


def _add_to_agent(missing: tuple[auth.SshKey, ...]) -> bool:
    """Offer to add keys no agent holds to yours, where their private key
    file sits next to the .pub; whether any was added."""
    target = auth.adding_agent()
    if target is None or not sys.stdin.isatty():
        return False
    added = False
    for key in missing:
        if key.beside is None:
            continue
        try:
            answer = input(
                f"agbox: the key of auth `{key.auth}` is in no SSH agent; add "
                f"{key.beside} to yours now? [Y/n] "
            )
        except EOFError:
            answer = "n"
        if answer.strip().lower() in ("", "y", "yes"):
            added = sshkeys.add_to_agent(key.beside, target) or added
    return added


def drop_token(config: cfg.Config, agent: Agent) -> None:
    """Remove the copies of tokens mounted at the start (the agent's, the git
    hosts', the MCP servers'), once no sandbox of this folder runs: each one
    took its own copy as it started."""
    path = generate.credential_file(config, agent)
    git = generate.git_token_folder(config)
    api = generate.api_token_folder(config)
    if not path.exists() and not git.exists() and not api.exists():
        return
    with startlock.tokens_unused(config) as unused:
        if not unused:
            return  # a start wrote them and mounts them now: its end removes them
        try:
            running = docker.running_containers(
                generate.project_name(config), agent.name
            )
        except OSError:  # no Docker: no sandbox runs either
            running = []
        if not running:
            path.unlink(missing_ok=True)
            shutil.rmtree(git, ignore_errors=True)
            shutil.rmtree(api, ignore_errors=True)


def run(
    config: cfg.Config, agent: Agent, command: list[str], analyse: bool = False
) -> int:
    """Start `command` in the sandbox. With analyse (the agent itself, no
    arguments of yours), its first message may be the self-analysis, and
    once you agree to what the agent proposed for its sandbox, the agent
    starts again in the rebuilt one to check it, up to ROUNDS times."""
    # One left from before (a session without a terminal, or ended early).
    applied = proposals.offer(config)
    rounds = 0
    try:
        while True:
            # From writing the tokens it mounts until its container runs.
            tokens = startlock.Tokens(config)
            try:
                with hidden.snapshot():
                    config, compose, why, label = _ready(config, agent, applied)
                    hidden_then = gitguard.hidden_folders(config)
            except BaseException:
                tokens.release()
                raise
            if not (analyse and agent.skills_dir and config.self_analysis):
                why = None
            if why:
                print(
                    f"agbox: the agent starts by checking this sandbox ({label}); "
                    "`agent.self_analysis: false` in agbox.yaml turns it off",
                    file=sys.stderr,
                    flush=True,
                )
                selfanalysis.record(config)
            started = [*command, selfanalysis.prompt(why)] if why else command
            tokens.release_when(_new_container(config, agent))
            progress.note(
                "starting the container: it sets up its firewall and proxy as "
                "root, then runs the agent"
            )
            requests = _requests(config, agent)
            mount = (
                ["--volume", f"{requests.path}:{sessionrequests.TARGET}"]
                if requests is not None
                else []
            )
            try:
                code = _compose(
                    config, compose, ["run", "--rm", *mount, agent.name, *started]
                )
                progress.note(f"the container exited (code {code})")
            finally:
                if requests is not None:
                    requests.stop()
                tokens.release()
                with progress.step("checking what git runs and what is hidden"):
                    gitguard.report(config, approval.store(config), hidden_then)
                workspace_cli.after_session(config)
            if rounds == ROUNDS:
                if proposal.pending(config):
                    print(
                        "agbox: the agent proposed more; start agbox again to "
                        "review it",
                        file=sys.stderr,
                    )
                return code
            progress.note("looking for what the agent proposed for its sandbox")
            applied = proposals.offer(config)
            if applied is None:
                return code
            rounds += 1
            if not analyse:
                print("agbox: the next start uses it", file=sys.stderr)
                return code
    finally:
        with progress.step("removing the tokens' copies the start mounted"):
            drop_token(config, agent)


def _requests(config: cfg.Config, agent: Agent) -> sessionrequests.Server | None:
    """For an isolated workspace: what lets the sandbox ask for a fetch now
    (agbox-fetch), listening until the session ends. A sandbox it can't be
    made for still starts: its branches are fetched when the session ends."""
    if not workspace.isolated(config):
        return None
    server = sessionrequests.Server(
        sessionrequests.socket_path(config.state_dir),
        lambda: workspace_cli.fetch_for_session(config, agent),
    )
    try:
        server.start()
    except OSError as error:
        print(
            f"agbox: warning: agbox-fetch won't work in this session "
            f"({approval.shown(str(error))}); the sandbox's branches are fetched "
            "when it ends",
            file=sys.stderr,
        )
        return None
    return server


def _new_container(config: cfg.Config, agent: Agent) -> Callable[[], bool]:
    """Whether a container of the agent runs that didn't before now."""
    project = generate.project_name(config)
    try:
        before = {cid for cid, _ in docker.running_containers(project, agent.name)}
    except OSError:  # no Docker: the start says so itself
        before = set()
    return lambda: any(
        cid not in before for cid, _ in docker.running_containers(project, agent.name)
    )


# How often in one run the agent starts again after a proposal was applied.
ROUNDS = 3


def _ready(
    config: cfg.Config, agent: Agent, applied: proposal.Applied | None
) -> tuple[cfg.Config, Path, str | None, str]:
    """prepare() for a start: the settings, the compose file, why the agent
    analyses its sandbox (None: it doesn't) and that in a few words. After
    a proposal was applied, the agent verifies it; when the sandbox won't
    start with it, agbox.yaml goes back as it was, and the agent is told why."""
    if applied is None:
        why = selfanalysis.reason(config)
        label = "first start" if why == selfanalysis.FIRST else "settings changed"
        return config, prepare(config, agent), why, label
    try:
        compose = prepare(applied.config, agent)
    except AgboxError as error:
        print(
            f"agbox: the sandbox did not start with the proposal ({error}); "
            f"{cfg.CONFIG_NAME} is back as it was",
            file=sys.stderr,
        )
        config = proposal.undo(applied)
        why = selfanalysis.failed(applied.summary)
        return config, prepare(config, agent), why, "the proposal did not start"
    why = selfanalysis.verify(applied.summary)
    return applied.config, compose, why, "to verify the proposal"


LEGACY_DIR = ".agbox"


def reset(config: cfg.Config, everything: bool, yes: bool) -> int:
    """Stop the folder's sandboxes and remove what agbox made for it, so the
    next start builds afresh; with `everything`, the agents' homes (login,
    history) and the approvals too, as at a first start."""
    docker.require_docker()
    project = generate.project_name(config)
    agents = [known_agent(name) for name in config.agents]
    containers = [
        cid for a in agents for cid, _ in docker.running_containers(project, a.name)
    ]
    images = [generate.image_name(config, a) for a in agents]
    volumes = (
        [v for a in agents for v in generate.home_volume_names(config, a)]
        if everything
        else []
    )
    # The clones go with --all only: they hold the agent's work. A project
    # taken out of `sandbox.projects` since leaves its clone: that goes too.
    isolated = everything and workspace.isolated(config)
    main = workspace.volume_name(config)
    clones = [main] if isolated else []
    if isolated:
        found = docker.volumes_starting(f"{main}-")
        if found is None:
            # The projects listed now, at least.
            found = [c.volume for c in workspace.clones(config)[1:]]
            print(
                "agbox: warning: Docker didn't list the volumes: the clone of a "
                "project taken out since may be left",
                file=sys.stderr,
            )
        clones += found
    lines = [
        f"{len(containers)} running sandbox(es) of this folder: stopped",
        f"the image(s): {', '.join(images)}",
        "this folder's network and generated files "
        f"({config.state_dir}); the next start rebuilds",
    ]
    # Where agbox kept its generated files in the folder before 2026-12-04.
    legacy = config.root / LEGACY_DIR
    old = not config.is_global and (legacy.is_dir() or legacy.is_symlink())
    if old:
        lines.append(f"{legacy}: agbox's old generated files, no longer used")
    if everything:
        lines += [
            f"the agents' homes, with their login and history: {', '.join(volumes)}",
            f"the approved settings ({approval.store(config)}): asked again",
        ]
    if isolated:
        lines.append(
            f"the sandbox's own clone(s) ({', '.join(clones)}), with their "
            "uncommitted work and "
            "the branches neither fetched nor pushed, and its ww state "
            f"({workspace.folder(config)})"
        )
    lines.append("kept: your outbound domains, agbox.yaml and the folder itself")
    if config.ssh:
        lines.append(
            "kept: SSH apps' access (`agbox disable ssh` removes it); the next "
            "connection rebuilds"
            + (
                ", once the settings are approved again (`agbox approve`)"
                if everything
                else ""
            )
        )
    print("agbox: reset removes:", file=sys.stderr)
    sys.stderr.writelines(f"  {line}\n" for line in lines)
    if config.is_global:
        print(
            "agbox: these are your global settings': the image"
            + (", homes and approvals" if everything else "")
            + " serve every folder that uses them",
            file=sys.stderr,
        )
    if not yes and not _asked("reset?"):
        print("agbox: nothing removed", file=sys.stderr)
        return 0
    # Not while a connection of an SSH app starts the sandbox.
    with startlock.starting(config):
        failed = docker.remove("container", containers)
        failed += docker.remove("network", [docker.services_network(config)])
        failed += docker.remove("image", images)
        failed += docker.remove("volume", volumes + (clones if isolated else []))
        shutil.rmtree(config.state_dir, ignore_errors=True)
    if old:
        if legacy.is_symlink():  # never what it points to
            legacy.unlink()
        else:
            shutil.rmtree(legacy, ignore_errors=True)
    if everything:
        shutil.rmtree(approval.store(config), ignore_errors=True)
        if isolated:
            shutil.rmtree(workspace.folder(config), ignore_errors=True)
        approval.forget_remotes(config)
    for line in failed:
        print(f"agbox: could not remove {line}", file=sys.stderr)
    print("agbox: reset" + (" (some parts are left, see above)" if failed else ""))
    return 1 if failed else 0


def _asked(question: str) -> bool:
    if not sys.stdin.isatty():
        raise AgboxError("this asks first: run it in a terminal, or add --yes")
    try:
        answer = input(f"agbox: {question} [y/N] ").strip().lower()
    except EOFError:
        answer = ""
    return answer in ("y", "yes")


def bash(config: cfg.Config, agent: Agent, new: bool) -> int:
    docker.require_docker()
    running = (
        []
        if new
        else docker.running_containers(generate.project_name(config), agent.name)
    )
    if not running:
        return run(config, agent, ["bash"])
    container_id, name = running[0]
    others = (
        f" ({len(running) - 1} more running; newest chosen)" if len(running) > 1 else ""
    )
    print(f"agbox: entering {name}{others}", file=sys.stderr, flush=True)
    try:
        return _exec_bash(config, container_id)
    finally:
        gitguard.report(config, approval.store(config))
        workspace_cli.after_session(config)


def _exec_bash(config: cfg.Config, container_id: str) -> int:
    args = [
        "docker",
        "exec",
        "-it",
        "-u",
        "agent",
        "-w",
        str(config.root),
        container_id,
        "bash",
    ]
    progress.command(args)
    return subprocess.call(args)


def compose_command(config: cfg.Config, compose: Path) -> list[str]:
    """`docker compose` for this sandbox, taking nothing from the folder that
    was not approved: the `compose:` of the approved copy of agbox.local.yaml
    (the agent may have changed or created the folder's own since), the
    project name from the
    generated file, and no `.env` (it could set COMPOSE_* variables)."""
    command = [
        "docker",
        "compose",
        "--project-name",
        generate.project_name(config),
        "--project-directory",
        str(config.config_dir),
        "--env-file",
        str(config.state_dir / "empty"),
        "-f",
        str(compose),
    ]
    override = approval.approved_override(config)
    if override is not None:
        command += ["-f", str(override)]
    return command


def _compose(config: cfg.Config, compose: Path, args: list[str]) -> int:
    command = [*compose_command(config, compose), *args]
    progress.command(command)
    return subprocess.call(command, env=docker.compose_env())


def agent_for(config: cfg.Config, name: str | None) -> Agent:
    name = name or config.default_agent
    known_agent(name)  # an unknown name is not something `agbox init` can add
    if name not in config.agents:
        raise cfg.ConfigError(
            f"agent `{name}` is not set up here; run `agbox init {name}`"
        )
    return known_agent(name)


def known_agent(name: str) -> Agent:
    try:
        return AGENTS[name]
    except KeyError:
        raise cfg.ConfigError(
            f"unknown agent `{name}`; available: {', '.join(AGENTS)}"
        ) from None
