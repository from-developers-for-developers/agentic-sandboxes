# SPDX-License-Identifier: GPL-3.0-or-later
"""Building the sandbox image and starting the agent, or a shell, in it."""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import (
    access,
    agentsetup,
    agentversion,
    approval,
    auth,
    buildguard,
    chatgptlogin,
    credentials,
    docker,
    egress,
    generate,
    gitrepos,
    hostwatch,
    livefiles,
    loginkeeper,
    mcplog,
    outbound,
    progress,
    projects,
    projectsetup,
    proposal,
    sandbox_imap,
    sandbox_inject,
    sandbox_project_setup,
    selfanalysis,
    sessionrequests,
    sshhost,
    startlock,
    workspace,
)
from .. import config as cfg
from ..agents import AGENTS, Agent
from ..errors import AgboxError
from . import proposals
from . import workspace as workspace_cli


def install(config: cfg.Config, agent: Agent) -> int:
    _check_build(config)
    return _build(config, agent, _version(config, agent))


def upgrade(config: cfg.Config, agent: Agent) -> int:
    """Rebuild the image with the agent's latest version, whatever
    agent.upgrade says; the image there is stays when that fails."""
    _check_build(config)
    version = agentversion.latest(agent, now=True)
    if version is None:
        raise AgboxError(f"{agent.title} has no version agbox can look up")
    have = _image_version(config, agent)
    if have == version and _outdated(config, agent, version) is None:
        print(f"agbox: {agent.title} {version} is the latest: nothing to do")
        return 0
    if (code := _build(config, agent, version)) != 0:
        raise AgboxError(
            "the build failed; see the output above. The image is as it was"
        )
    was = f"{have} -> " if have and have != version else ""
    print(
        f"agbox: {agent.title} {was}{version}; sandboxes already running keep "
        "what they started with"
    )
    return code


def _check_build(config: cfg.Config) -> None:
    docker.require_docker()
    workspace.check_repositories(config)
    approval.check(config)
    buildguard.check(config, approval.store(config))


def _image_version(config: cfg.Config, agent: Agent) -> str | None:
    """The version of the agent the image was built with, if it says."""
    labels = docker.image_labels(generate.image_name(config, agent)) or {}
    return agentversion.checked(labels.get(generate.VERSION_LABEL))


def _version(config: cfg.Config, agent: Agent) -> str | None:
    """The version of the agent the image should have: the latest, or with
    agent.upgrade off, and when that can't be told, the one it has."""
    have = _image_version(config, agent)
    if have and not config.upgrade:
        return have
    try:
        return agentversion.latest(agent)
    except AgboxError as error:
        version = have or agentversion.known(agent)
        print(
            f"agbox: {approval.shown(str(error))}; "
            + (f"using {version}" if version else "going on without"),
            file=sys.stderr,
        )
        return version


def ssh_client_key(config: cfg.Config) -> str | None:
    """The public key for the sandbox's sshd (`agbox enable ssh --app-login`)."""
    if config.ssh != cfg.SSH_APP_LOGIN:
        return None
    return sshhost.client_public_key()


def handed_over(config: cfg.Config, agent: Agent) -> dict[str, str | None]:
    """The tokens a start gives the sandbox, as stored now (to tell a running
    sandbox's from them: never shown or written as they are). A password
    manager's token counts by its reference, not read: reading asks for an
    approval each time, and a value changed there is the next start's. A login
    agbox renews counts by whose it is: a running sandbox is given the new one."""
    login = renewed_login(agent)
    given: dict[str, str | None] = {"agent": credentials.load(agent.name)}
    if login is not None:
        whose = chatgptlogin.parse(login)
        given["agent"] = f"{whose.account} {whose.user}"
    tools = [config.auth[tool.auth] for tool in config.tools.values()]
    secrets = [config.auth[name] for name in config.inject_names]
    for entry in [*access.used(config), *tools, *secrets]:
        if entry.reference is not None:
            given[f"auth.{entry.name}"] = f"{entry.reference} {entry.user}"
        else:
            given[f"auth.{entry.name}"] = auth.token(entry)
    return given


def renewed_login(agent: Agent) -> str | None:
    """The agent's stored login, when it is of a kind agbox must renew."""
    token = credentials.load(agent.name)
    kind = agent.credential.kind_of(token) if agent.credential and token else None
    return token if kind is not None and kind.login else None


def _build(config: cfg.Config, agent: Agent, version: str | None = None) -> int:
    name = generate.image_name(config, agent)
    before = docker.image_id(name)
    base, text, _, _ = _recipe(config, agent, build=True, version=version)
    networks = [docker.services_network(config)] if config.service_names else []
    compose = generate.write_all(
        config,
        agent,
        dockerfile_text=text,
        networks=networks,
        ssh_client_key=ssh_client_key(config),
        covered=workspace.sandbox_covered(config, workspace_cli.started_in),
        # No gateways: the services network may not exist before the first
        # start, and prepare() writes the file the sandbox runs from.
    )
    print(f"agbox: building {name} on {base}", flush=True)
    code = _compose(config, compose, ["build", agent.name])
    if code == 0:
        docker.remove_replaced(before, name)
    return code


def _recipe(
    config: cfg.Config, agent: Agent, build: bool, version: str | None = None
) -> tuple[str, str, str, dict[str, str]]:
    """(base, Dockerfile text, recipe hash, host values) as the image should be now."""
    base = docker.resolve_base(config, build=build)
    values = cfg.read_host_values(config)
    text, digest = generate.dockerfile(
        config, agent, base, docker.image_id(base), values, version
    )
    return base, text, digest, values


def _outdated(
    config: cfg.Config, agent: Agent, version: str | None = None
) -> str | None:
    """Why the sandbox image must be rebuilt, or None when it is up to date.
    version: the agent's version it should have (None: whichever it has, so
    a new release alone never makes a running sandbox out of date)."""
    labels = docker.image_labels(generate.image_name(config, agent))
    if labels is None:
        return "no sandbox image yet"
    if labels.get("agbox.image-format") != generate.IMAGE_FORMAT:
        return "the image was built by an older agbox"
    if not (config.state_dir / f"{agent.name}.Dockerfile").is_file():
        return "agbox keeps its generated files outside the folder now"
    have = agentversion.checked(labels.get(generate.VERSION_LABEL))
    base, _, digest, values = _recipe(config, agent, build=False, version=have)
    if labels.get("agbox.recipe") == digest:
        if version is None or version == have:
            return None
        return (
            f"{agent.title} {have or '(unknown version)'} -> {version} "
            f"(`agent.upgrade: false` in {cfg.CONFIG_NAME} keeps a version)"
        )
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


def prepare(config: cfg.Config, agent: Agent) -> Path:
    """Everything before a sandbox starts: approved settings, an up-to-date
    image, services connected, files generated, the clones filled. Returns
    the compose file."""
    docker.require_docker()
    # Before anything a refusal would waste: approval, a token, an image build.
    with progress.step("checking every folder is a repository to clone"):
        workspace.check_repositories(config)
        missing = workspace.check_folders(config, workspace_cli.started_in)
    for line in missing:
        print(f"agbox: {approval.shown(line)}", file=sys.stderr)
    with progress.step("checking the settings are approved"):
        # Read once: what is approved is what the sandbox gets.
        remotes = projects.remotes(config)
        for problem in projects.unreadable(config):
            print(f"agbox: warning: {approval.shown(problem)}", file=sys.stderr)
        approval.check(config, remotes=remotes)
    with progress.step("checking what the image is built from"):
        buildguard.check(config, approval.store(config))
    # Before a build: a missing token stops the start at once.
    with progress.step("getting the tokens the sandbox uses"):
        token = _token(config, agent)
        _read_ahead(config, agent.name)
        git = _git(config, remotes)
        api_tokens = _api_tokens(config, agent.name)
        tool_tokens = _tool_tokens(config, remotes)
        secrets = _inject_secrets(config)
    with progress.step("checking the sandbox image is up to date"):
        version = _version(config, agent)
        reason = _outdated(config, agent, version)
    if reason:
        print(
            f"agbox: rebuilding the sandbox image: {reason}",
            file=sys.stderr,
            flush=True,
        )
        with progress.step("rebuilding the sandbox image"):
            _rebuild(config, agent, version)
    outbound.publish(config)  # picks up changed defaults too
    project = generate.project_name(config)
    with progress.step("connecting the sandbox's networks"):
        services = docker.connect_services(config, project)
        networks = [services] if services else []
        gateways = docker.network_gateways(networks)
    with progress.step("writing the sandbox's files"):
        # Regenerated every time, so newly matching hidden paths are covered.
        covered = workspace.sandbox_covered(config, workspace_cli.started_in)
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
            tool_tokens=tool_tokens,
            inject_secrets=secrets,
            covered=covered,
            **_setup(config, agent),
        )
    with progress.step("bringing the sandbox's clone up to date"):
        workspace_cli.fill(config, agent)
    with progress.step("looking for what weakens the sandbox"):
        warnings = [
            *git.warnings,
            *docker.exposure_warnings(
                networks,
                project,
                config.root,
                [*covered.paths(), *(folder.root for folder in config.folders)],
            ),
            *docker.desktop_warnings(),
            *mcplog.warnings(config, agent.name),
            *outbound.limit_warnings(config),
        ]
    for warning in warnings:
        print(f"agbox: warning: {approval.shown(warning)}", file=sys.stderr)
    return compose


def _setup(config: cfg.Config, agent: Agent) -> dict[str, Any]:
    """What write_all needs for sandbox.setup, asked of Docker."""
    if not config.setup:
        return {}
    labels = docker.image_labels(generate.image_name(config, agent)) or {}
    return {
        "setup_image": projectsetup.image_key(config, labels),
        "busy": workspace_cli.running(config),
    }


def _rebuild(config: cfg.Config, agent: Agent, version: str | None) -> None:
    """Rebuild the image for a start. When only a newer agent was missing
    and that fails (no network, say), the start goes on with the one it has."""
    try:
        if _build(config, agent, version) != 0:
            raise AgboxError("the rebuild failed; see the output above")
    except AgboxError as error:
        if _outdated(config, agent) is not None:
            raise
        print(
            f"agbox: warning: {agent.title} was not upgraded "
            f"({approval.shown(str(error))}); starting the version the image has",
            file=sys.stderr,
        )


def _token(config: cfg.Config, agent: Agent) -> str:
    """The agent's stored token, of a kind its API takes; the sandbox never
    starts without one."""
    if agent.credential is None:
        raise AgboxError(f"{agent.title}'s login can't be kept on this machine")
    token = credentials.load(agent.name)
    if token is None:
        raise AgboxError(
            f"{agent.title} needs its token stored on this machine, and none "
            f"is: {agent.credential.how_to_get}"
        )
    kind = agent.credential.kind_of(token)
    if kind is None:
        raise AgboxError(
            f"{agent.title}'s stored token is not a "
            f"{agent.credential.accepted()}; store one: "
            f"{agent.credential.how_to_get}"
        )
    return chatgptlogin.current(agent.name) if kind.login else token


def _git(config: cfg.Config, remotes: list[gitrepos.Remote]) -> access.Setup:
    """What the folder's remotes get in the sandbox, worked out on this
    machine at each start (see access.py). A token not stored yet is asked
    for in a terminal. Stops when what `git.access` needs can't be had."""
    strict = config.outbound == "strict"
    tokens: dict[str, str] = {}
    for entry in access.used(config):
        tokens[entry.name] = auth.token(entry) or _ask_token(
            entry, gitrepos.HOW_TO_GET, auth.token_alone(config, entry.name, remotes)
        )
    git = access.plan(config, remotes, lambda entry: tokens[entry.name])
    for route in git.tokens:
        if strict and not outbound.reaches(config, route.host):
            raise AgboxError(
                f"git.access gives a token for {route.text}, but {route.host} is "
                f"not on this sandbox's outbound list: run `agbox allow "
                f"{route.host}` on this machine"
            )
    return git


def _read_ahead(config: cfg.Config, agent: str) -> None:
    """The password managers' tokens _git, _api_tokens and _tool_tokens take,
    read in one go: each read alone may sign in anew. No MCP server's or tool's
    when a strict outbound list refuses one of their hosts: the start
    stops there, and reads none after it."""
    entries = access.used(config)
    apis: list[cfg.ApiAccess | cfg.ToolAccess] = [
        *config.api(agent).values(),
        *config.tools.values(),
    ]
    hosts = [*(api.host for api in apis), *config.inject_hosts]
    if (
        config.outbound != "strict"
        or all(outbound.reaches(config, host) for host in hosts)
        and all(
            outbound.reaches(config, host, sandbox_imap.PORT)
            for host in config.mailboxes
        )
    ):
        entries += [config.auth[api.auth] for api in apis]
        entries += [config.auth[name] for name in config.inject_names]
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


def _tool_tokens(config: cfg.Config, remotes: list[gitrepos.Remote]) -> list[str]:
    """The "user:token" of each of security.api_tokens' hosts, in order; one
    not stored yet is asked for in a terminal. Stops where the proxy couldn't
    add them: with open outbound tools don't go through it."""
    if config.tools and config.outbound != "strict":
        raise AgboxError(
            "security.api_tokens needs `outbound: strict`: with `open`, tools "
            "connect past the proxy that adds the tokens. Set it, or remove "
            f"api_tokens ({', '.join(config.tools)})"
        )
    for host in config.tools:
        if not outbound.reaches(config, host):
            raise AgboxError(
                f"security.api_tokens gives a token for {host}, which is not on "
                f"this sandbox's outbound list: run `agbox allow {host}` on this "
                "machine"
            )
    secrets = []
    for tool in config.tools.values():
        entry = config.auth[tool.auth]
        secrets.append(
            auth.token(entry)
            or _ask_token(
                entry,
                auth.TOOL_HOW_TO_GET,
                auth.token_alone(config, entry.name, remotes),
            )
        )
    return secrets


def _inject_secrets(config: cfg.Config) -> dict[str, str]:
    """security.inject's secrets by their `auth` name; one not stored yet is
    asked for in a terminal. Stops where the proxy couldn't put them in."""
    if (config.injected or config.mailboxes) and config.outbound != "strict":
        raise AgboxError(
            "security.inject needs `outbound: strict`: with `open`, programs "
            "connect past the proxy that puts the secrets in"
        )
    if config.limited and config.outbound != "strict":
        raise AgboxError(
            "security.limits needs `outbound: strict`: with `open`, programs "
            "connect past the proxy that holds them to it"
        )
    for host in config.inject_hosts:
        if not outbound.reaches(config, host):
            raise AgboxError(
                f"security.inject has a rule for {host}, which is not on this "
                f"sandbox's outbound list: run `agbox allow {host}` on this machine"
            )
    for host in config.mailboxes:
        if not outbound.reaches(config, host, sandbox_imap.PORT):
            listed = f"{host}:{sandbox_imap.PORT}"
            raise AgboxError(
                f"security.inject has a rule for the mailbox {host}, and {listed} is "
                f"not on this sandbox's outbound list: run `agbox allow {listed}` on "
                "this machine"
            )
    secrets = {}
    for name in config.inject_names:
        entry = config.auth[name]
        secret = auth.injected(config, entry)
        master = name == cfg.INJECT_MASTER
        if secret is None and master:
            secret = auth.new_master(entry)
            print(
                "agbox: made the master secret that security.inject makes new "
                "passwords from, and stored it on this machine; without it, those "
                "passwords are lost (to keep your own: `master` in `auth`)",
                file=sys.stderr,
            )
        if secret is None:
            asked = _ask_token(
                entry,
                auth.how_to_get(config, name),
                alone=True,
                whole=config.only_injected(name),
            )
            secret = asked.partition(":")[2]
        totp = entry.kind == cfg.KIND_TOTP or sandbox_inject.is_totp(secret)
        if master or totp:
            try:
                if master:
                    sandbox_inject.Creator(secret, ())
                else:
                    sandbox_inject.Totp(secret)
            except ValueError as error:
                raise AgboxError(f"auth: `{name}`: {error}") from None
        secrets[name] = secret
    return secrets


def _ask_token(
    entry: cfg.Auth, hint: str, alone: bool = False, whole: bool = False
) -> str:
    """A token entry's secret, asked for now in a terminal and stored."""
    from .auth import ask_secret

    if not sys.stdin.isatty():
        raise AgboxError(
            f"auth: `{entry.name}` needs its token, and none is stored: run "
            f"`agbox auth set {entry.name}` on this machine"
        )
    print(f"agbox: auth `{entry.name}` has no token stored yet: {hint}")
    secret = ask_secret(entry.name, alone=alone, whole=whole)
    if secret is None:
        raise AgboxError(f"not started: no token for auth `{entry.name}`")
    credentials.store(entry.token_name, secret, spaces=whole)
    print(f"agbox: stored the token of `{entry.name}` on this machine")
    return secret


def drop_token(config: cfg.Config, agent: Agent) -> None:
    """Remove the copies of tokens mounted at the start (the agent's, the git
    hosts', the MCP servers', the tools'), once no sandbox of this folder runs: each one
    took its own copy as it started."""
    path = generate.credential_file(config, agent)
    git = generate.git_token_folder(config)
    api = generate.api_token_folder(config)
    tools = generate.tools_file(config)
    inject = generate.inject_file(config)
    log = generate.mcp_log_setup_file(config)
    if not any(p.exists() for p in (path, git, api, tools, inject, log)):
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
            tools.unlink(missing_ok=True)
            inject.unlink(missing_ok=True)
            log.unlink(missing_ok=True)


def run(
    config: cfg.Config,
    agent: Agent,
    command: list[str],
    analyse: bool = False,
    verify: bool = False,
) -> int:
    """Start `command` in the sandbox. With analyse, its first message may be
    the self-analysis. With verify, once you agree to what the agent proposed
    for its sandbox, the agent goes on with its last conversation in the
    rebuilt one, to check it, up to ROUNDS times. Both only for the agent
    without arguments of yours. After `agbox init` left the settings to the
    agent (agentsetup.py), this run is its setup: it may propose more, and one
    agbox won't take goes back to it."""
    setup = analyse and verify and _setting_up(config)
    # One left from before (a session without a terminal, or ended early).
    applied = proposals.offer(config, wide=setup)
    if setup and applied is not None:
        agentsetup.end(config)
    rounds = 0
    # Why agbox didn't take the setup's proposal, for the agent to correct it.
    refused: list[str] = []
    correcting = False
    changed = applied is not None
    # Whether the agent had no conversation to go on with: it starts anew.
    anew = False
    try:
        while True:
            # From writing the tokens it mounts until its container runs.
            tokens = startlock.Tokens(config)
            try:
                if setup and applied is None:
                    bare = agentsetup.bare(config, agent)
                    _, compose, why, label = _ready(bare, agent, None)
                elif anew:  # the proposal is applied, or undone, already
                    compose = prepare(config, agent)
                else:
                    config, compose, why, label = _ready(config, agent, applied)
            except BaseException:
                tokens.release()
                raise
            if not anew:  # else it is told the same again
                correcting = bool(refused)
                if setup and applied is None:
                    why = agentsetup.START
                    if refused:
                        why = agentsetup.refused(refused[0])
                refused.clear()
            checks = verify and (applied is not None or correcting)
            if checks:
                command = agent.command + ([] if anew else agent.resume)
            asks = config.self_analysis or setup
            if not ((analyse or checks) and agent.skills_dir and asks):
                why = None
            if why and setup:
                selfanalysis.record(config)
            if why and setup and not checks:
                print(
                    f"agbox: {agent.title} sets this sandbox up now: it reads the "
                    "project and asks you in the chat; at the end, type /exit to "
                    "see what it proposes",
                    file=sys.stderr,
                    flush=True,
                )
            elif why and not setup and not anew:
                print(
                    f"agbox: the agent starts by checking this sandbox ({label}); "
                    "`agent.self_analysis: false` in agbox.yaml turns it off",
                    file=sys.stderr,
                    flush=True,
                )
                selfanalysis.record(config)
            skill = agentsetup.SKILL if setup else selfanalysis.SKILL
            started = (
                [*command, selfanalysis.prompt(agent, why, skill)] if why else command
            )
            tokens.release_when(_new_container(config, agent))
            progress.note(
                "starting the container: it sets up its firewall and proxy as "
                "root, then runs the agent"
            )
            requests = _requests(config, agent)
            options = (
                ["--volume", f"{requests.path}:{sessionrequests.TARGET}"]
                if requests is not None
                else []
            )
            if config.setup and verify and agent.skills_dir and config.self_analysis:
                # The agent's own session: it is told when the setup fails.
                tell = (
                    sandbox_project_setup.TELL_ADD
                    if why
                    else sandbox_project_setup.TELL_NEW + selfanalysis.prompt(agent, "")
                )
                options += ["--env", f"{sandbox_project_setup.TELL}={tell}"]
            watcher = _watcher(config, agent)
            exchanger = _exchanger(config, agent)
            keeper = _keeper(config, agent)
            began = time.monotonic()
            try:
                code = _compose(
                    config, compose, ["run", "--rm", *options, agent.name, *started]
                )
                lasted = time.monotonic() - began
                progress.note(f"the container exited (code {code})")
            finally:
                watcher.stop()
                if exchanger is not None:
                    _stop_exchanging(exchanger)
                if keeper is not None:
                    _stop_keeping(keeper, agent)
                if watcher.problem:
                    print(
                        "agbox: warning: your newer commits did not reach the "
                        f"session ({approval.shown(watcher.problem)}); the next "
                        f"start or `{workspace_cli.agbox} push` brings them",
                        file=sys.stderr,
                    )
                if requests is not None:
                    requests.stop()
                tokens.release()
                workspace_cli.after_session(config)
            if (
                checks
                and not anew
                and code == agent.resume_failed
                and lasted < RESUME_FAILS_WITHIN
            ):
                print(
                    f"agbox: {agent.title} could not go on with an earlier "
                    "conversation; starting a new one",
                    file=sys.stderr,
                    flush=True,
                )
                anew = True
                continue
            anew = False
            if rounds == ROUNDS:
                if proposal.pending(config):
                    print(
                        "agbox: the agent proposed more; start agbox again to "
                        "review it",
                        file=sys.stderr,
                    )
                return code
            progress.note("looking for what the agent proposed for its sandbox")
            applied = proposals.offer(config, wide=setup, refused=refused)
            if setup and refused:
                print("agbox: the agent goes on, to correct it", file=sys.stderr)
                rounds += 1
                continue
            if setup and not proposal.pending(config):
                agentsetup.end(config)  # asked about, or there was none
                if applied is None and not changed:
                    print(
                        "agbox: the sandbox keeps the settings `agbox init` wrote; "
                        "`agbox` goes on with them, "
                        f"{agent.skill_sign}agbox-setup in the agent proposes what "
                        "is missing, and `agbox init` changes the rest (git "
                        "remotes' tokens among it)",
                        file=sys.stderr,
                    )
            if applied is None:
                return code
            changed = True
            rounds += 1
            if not verify:
                print("agbox: the next start uses it", file=sys.stderr)
                return code
    finally:
        with progress.step("removing the tokens' copies the start mounted"):
            drop_token(config, agent)


def _setting_up(config: cfg.Config) -> bool:
    """Whether this run is the setup you left to the agent: not once the
    settings give it what a setup session must not have."""
    if not agentsetup.pending(config):
        return False
    given = agentsetup.gives(config)
    if given:
        agentsetup.end(config)
        print(
            f"agbox: the settings give {', '.join(given)} now, so the agent starts "
            "as usual instead of setting the sandbox up",
            file=sys.stderr,
        )
    return not given


def _requests(config: cfg.Config, agent: Agent) -> sessionrequests.Server | None:
    """What lets the sandbox ask for a fetch now (agbox-fetch), listening
    until the session ends. A sandbox it can't be made for still starts: its
    branches are fetched when the session ends."""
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


def _watcher(config: cfg.Config, agent: Agent) -> hostwatch.Watcher:
    """Sends your new commits in until the session ends."""
    watcher = hostwatch.Watcher(
        workspace.clones(config),
        lambda clones: workspace_cli.send_for_session(config, agent, clones),
    )
    watcher.start()
    return watcher


def _exchanger(config: cfg.Config, agent: Agent) -> livefiles.Exchanger | None:
    """With `sandbox.shared: live`, exchanges the shared folder's files until
    the session ends."""
    if not config.live:
        return None
    project = generate.project_name(config)

    def container() -> str | None:
        found = docker.running_containers(project, agent.name)
        return found[0][0] if found else None

    exchanger = livefiles.Exchanger(
        workspace.clones(config),
        container,
        lambda: workspace_cli.exchange_for_session(config, agent),
    )
    exchanger.start()
    return exchanger


def _keeper(config: cfg.Config, agent: Agent) -> loginkeeper.Keeper | None:
    """Renews the agent's login until the session ends, when it is of a kind
    that must be."""
    login = renewed_login(agent)
    if login is None:
        return None
    project = generate.project_name(config)
    keeper = loginkeeper.Keeper(
        agent.name,
        login,
        lambda: [cid for cid, _ in docker.running_containers(project, agent.name)],
    )
    keeper.start()
    return keeper


def _stop_keeping(keeper: loginkeeper.Keeper, agent: Agent) -> None:
    keeper.stop()
    if keeper.problem:
        print(
            f"agbox: warning: {agent.title}'s login was not renewed during the "
            f"session ({approval.shown(keeper.problem)})",
            file=sys.stderr,
        )


def _stop_exchanging(exchanger: livefiles.Exchanger) -> None:
    exchanger.stop()
    for line in exchanger.notes:
        print(f"agbox: {line}", file=sys.stderr)
    if exchanger.problem:
        print(
            "agbox: warning: the shared folder stopped crossing by itself "
            f"({approval.shown(exchanger.problem)})",
            file=sys.stderr,
        )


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
# Seconds from starting the container in which the agent ending with its
# `resume_failed` code means it had no conversation to go on with; a session
# that lasted longer was one, however it ended.
RESUME_FAILS_WITHIN = 60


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
            f"{cfg.CONFIG_NAME} is back as it was"
            + (f", and so is {cfg.OVERRIDE_NAME}" if applied.local else ""),
            file=sys.stderr,
        )
        config = proposal.undo(applied)
        why = selfanalysis.failed(applied.summary)
        return config, prepare(config, agent), why, "the proposal did not start"
    why = selfanalysis.verify(applied.summary)
    return applied.config, compose, why, "to verify the proposal"


LEGACY_DIR = ".agbox"


def _old_files(legacy: Path) -> list[Path]:
    """What agbox generated in the folder before 2026-12-04: all of .agbox but
    the shared folder, which holds your files."""
    if legacy.is_symlink():
        return [legacy]
    if not legacy.is_dir():
        return []
    shared = legacy.parent / cfg.SHARED
    found = sorted(path for path in legacy.iterdir() if path != shared)
    return found if shared.exists() or shared.is_symlink() else [legacy]


def reset(
    config: cfg.Config, everything: bool, yes: bool, delete_folders: bool = False
) -> int:
    """Stop the folder's sandboxes and remove what agbox made for it, so the
    next start builds afresh; with `everything`, the agents' homes (settings,
    history) and the approvals too, as at a first start. The sandbox's own
    folders (sandbox.folders) may hold the only copy of what is in them: they
    go only when asked about apart, or with `delete_folders`."""
    if delete_folders and not everything:
        raise AgboxError("--delete-folders goes with `agbox reset --all`")
    docker.require_docker()
    folders = workspace.kept_on_disk(config) if everything else []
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
    main = workspace.volume_name(config)
    clones = [main] if everything else []
    if everything:
        found = docker.volumes_starting(f"{main}-")
        if found is None:
            # The projects listed now, at least.
            found = [c.volume for c in workspace.clones(config) if c.name]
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
    old = [] if config.is_global else _old_files(config.root / LEGACY_DIR)
    if old:
        lines.append(
            "agbox's old generated files, no longer used: "
            + ", ".join(str(path) for path in old)
        )
    if everything:
        lines += [
            f"the agents' homes, with their settings and history: {', '.join(volumes)}",
            f"the approved settings ({approval.store(config)}): asked again",
            f"the log of its MCP calls, if any ({mcplog.folder(config)})",
            f"the log of its connections, if any ({egress.folder(config)})",
            f"the sandbox's own clone(s) ({', '.join(clones)}), with their "
            "uncommitted work and the branches neither fetched nor pushed",
        ]
        if folders and delete_folders:
            lines.append(
                "the sandbox's own folders (sandbox.folders), with all in them: "
                + ", ".join(str(path) for path in folders)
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
    if folders and not delete_folders:
        print(
            "agbox: the sandbox's own folders (sandbox.folders), maybe the only "
            "copy of what is in them:",
            file=sys.stderr,
        )
        sys.stderr.writelines(f"  {path}\n" for path in folders)
        if yes:
            print("agbox: kept (--delete-folders removes them)", file=sys.stderr)
        else:
            delete_folders = _asked("delete them too?")
    # Not while a connection of an SSH app starts the sandbox.
    with startlock.starting(config):
        failed = docker.remove("container", containers)
        failed += docker.remove("network", [docker.services_network(config)])
        failed += docker.remove("image", images)
        failed += docker.remove("volume", volumes + clones)
        shutil.rmtree(config.state_dir, ignore_errors=True)
    for path in old:
        if path.is_symlink() or not path.is_dir():  # never what a link points to
            path.unlink(missing_ok=True)
        else:
            shutil.rmtree(path, ignore_errors=True)
    if everything:
        shutil.rmtree(approval.store(config), ignore_errors=True)
        # Only what agbox notes there, and the folders you agreed to.
        records = workspace.folder(config)
        if not records.is_symlink() and records.is_dir():
            for path in records.iterdir():
                if path.is_symlink() or not path.is_dir():
                    path.unlink(missing_ok=True)
        if delete_folders:
            for path in folders:
                if path.is_symlink() or not path.is_dir():
                    path.unlink(missing_ok=True)
                else:
                    shutil.rmtree(path, ignore_errors=True)
                if path.exists():
                    failed.append(f"folder {path}")
        shutil.rmtree(mcplog.folder(config), ignore_errors=True)
        shutil.rmtree(egress.folder(config), ignore_errors=True)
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
    """`docker compose` for this sandbox, taking nothing from the folder: the
    generated file alone, the project name given, and no `.env` (it could set
    COMPOSE_* variables)."""
    return [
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
