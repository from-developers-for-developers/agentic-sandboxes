# SPDX-License-Identifier: GPL-3.0-or-later
"""Write the generated files: one Dockerfile and one compose file per agent,
plus the shared setup and entrypoint scripts, in Config.state_dir (agbox's
cache, outside the folder, where the agent can neither change them nor turn
them into links to files on this machine).

The compose file is rewritten on every start so the hidden paths always match
the config and the commit the clone checks out; nothing else is merged into
it: the settings that change it (sandbox.memory, sandbox.mounts) are agbox's
own. agent.env goes into the agent's managed settings, never the container's
environment.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict
from importlib.resources import files
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from . import (
    access,
    chatgptlogin,
    egress,
    mcplog,
    outbound,
    private,
    projects,
    projectsetup,
    proposal,
    sandbox_fetch,
    sandbox_inject,
    sandbox_project_setup,
    sessionrequests,
    tomltext,
    workspace,
)
from .agents import Agent, CredentialKind
from .config import (
    CA_BUNDLE,
    CONFIG_NAME,
    GITHUB_API,
    INJECT_MASTER,
    KIND_TOTP,
    SSH_APP_LOGIN,
    TOOL_CA_FILE,
    Config,
    ConfigError,
    app_name,
    cache_dir,
    inject_placeholder,
    inject_variable,
    mcp_proxied,
)
from .docker import DEFAULT_IMAGE
from .rules import RULES_NAME

HOME = "/home/agent"
# Bumped when the image and the generated compose file must change together.
IMAGE_FORMAT = "16"
# The image's label with the version of the agent in it.
VERSION_LABEL = "agbox.agent-version"
PROXY_PY = (Path(__file__).with_name("sandbox_proxy.py")).read_text(encoding="utf-8")
INJECT_PY = (Path(__file__).with_name("sandbox_inject.py")).read_text(encoding="utf-8")
IMAP_PY = (Path(__file__).with_name("sandbox_imap.py")).read_text(encoding="utf-8")
MCPLOG_PY = (Path(__file__).with_name("sandbox_mcplog.py")).read_text(encoding="utf-8")
FETCH_PY = (Path(__file__).with_name("sandbox_fetch.py")).read_text(encoding="utf-8")
PROJECT_SETUP_PY = (
    Path(__file__).with_name("sandbox_project_setup.py").read_text(encoding="utf-8")
)
# agbox's own skills, mounted read-only here; the entrypoint copies them where
# the agent reads skills.
SSH_SESSION_PY = (Path(__file__).with_name("sandbox_ssh_session.py")).read_text(
    encoding="utf-8"
)
# With `agbox enable ssh`: sshd's settings and host key, and the key your ssh
# logs in with (app-login).
SSH_DIR = "/etc/agbox/ssh"
SSH_AUTHORIZED_TARGET = f"{SSH_DIR}/authorized_keys"
SKILLS_TARGET = "/opt/agbox/skills"
_SKILL_ASSETS = files("agentic_sandboxes") / "assets" / "skills"
# How to write a proposal, the same in every skill that writes one.
_PROPOSAL_FORMAT = (_SKILL_ASSETS / "proposal.md").read_text(encoding="utf-8")
SKILLS = {
    name: (_SKILL_ASSETS / name / "SKILL.md")
    .read_text(encoding="utf-8")
    .replace("@PROPOSAL_FORMAT@", _PROPOSAL_FORMAT.rstrip("\n"))
    .replace("@PROPOSAL_FILE@", f"{proposal.MOUNT_TARGET}/{proposal.FILE_NAME}")
    for name in (
        "agbox-self-analysis",
        "agbox-setup",
        "agbox-project-setup",
        "agbox-security-check",
    )
}
# In a skill's text, how to run another; and in its header, that only the user
# starts it, which Codex reads from a file of its own beside it.
_SKILL_CALL = re.compile(r"(?<=`)/(?=agbox-)")
_USER_ONLY = "\ndisable-model-invocation: true\n"
_CODEX_USER_ONLY = "policy:\n  allow_implicit_invocation: false\n"
# The sandbox's variables an MCP server started in it needs, for an agent that
# doesn't pass its own on (Agent.mcp_settings), beside config.tool_environment.
MCP_VARIABLES = (
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    "GH_REPO",
    "AGBOX",
)
PROXY_PORT = 3128
# The proxy's port for the agent's API calls (sandbox_proxy.CREDENTIAL_LISTEN),
# and where the agent's token is mounted: in a folder the entrypoint closes to
# everyone but root before the agent starts.
CREDENTIAL_PORT = 3129
CREDENTIAL_TARGET = "/run/agbox-credential/token"
GIT_TOKENS_TARGET = "/run/agbox-credential/git"
# The tokens remote MCP servers' `auth:` gives hosts, for the proxy's API port
# (config.API_PORT).
API_TOKENS_TARGET = "/run/agbox-credential/api"
# security.api_tokens: what the proxy adds, to which hosts' requests
# (tools_setup).
TOOLS_TARGET = "/run/agbox-credential/tools.json"
# security.inject: its rules and secrets (inject_setup).
INJECT_TARGET = "/run/agbox-credential/inject.json"
# security.mcp_log: what the proxy needs for it (mcplog.setup), and the folder
# the entrypoint makes the session's log in. In that folder too: the agent has
# your user's ids, so only the closed folder keeps the log from it.
MCP_LOG_SETUP_TARGET = "/run/agbox-credential/mcp-log.json"
MCP_LOG_TARGET = "/run/agbox-credential/mcp-log"
# Strict outbound: the folder of the egress log (egress.py), closed likewise.
EGRESS_LOG_TARGET = "/run/agbox-credential/egress-log"
# The proxy's DNS responder (sandbox_proxy.DNS_LISTEN).
DNS_PORT = 3053
PIDS_LIMIT = 4096
# This machine as the sandbox names it (security.host_ports).
HOST_NAME = "host.docker.internal"
# The share of Docker's memory the sandbox may use, so a runaway build can't
# starve Docker's VM (or a Linux host) and the services beside it.
MEMORY_SHARE = 0.75
# Root's capabilities while the entrypoint sets the sandbox up, and nothing
# more: the agent gets none, and neither does a session `docker exec` opens.
# setpriv: SETUID, SETGID (switch user), SETPCAP (empty the bounding set).
START_CAPABILITIES = ("SETUID", "SETGID", "SETPCAP")
# The firewall (iptables: NET_RAW for its legacy variant).
FIREWALL_CAPABILITIES = ("NET_ADMIN", "NET_RAW")
# The session socket's relay (agbox-fetch) and the proxy's folders, and the
# relay's reading of a socket owned by the host user.
FILE_CAPABILITIES = ("CHOWN", "DAC_OVERRIDE")
# What tells the agent's CLI which terminal it runs in (Shift+Enter, colours):
# passed on from this machine when set. None of them holds a secret.
TERMINAL_VARIABLES = (
    "TERM",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "COLORTERM",
    "LC_TERMINAL",
    "LC_TERMINAL_VERSION",
)
HEADER = f"Generated by agbox from {CONFIG_NAME}: do not edit, agbox rewrites it."


def _asset(name: str) -> str:
    """A shell script shipped in assets/, with its placeholders filled in."""
    text = (files("agentic_sandboxes") / "assets" / name).read_text(encoding="utf-8")
    return (
        text.replace("@HEADER@", HEADER)
        .replace("@REQUESTS_UPSTREAM@", sessionrequests.TARGET)
        .replace("@REQUESTS_SOCKET@", sandbox_fetch.SOCKET)
        .replace("@HOME@", HOME)
        .replace("@SKILLS_TARGET@", SKILLS_TARGET)
        .replace("@PROJECT_SETUP_TARGET@", sandbox_project_setup.TARGET)
        .replace("@DNS_PORT@", str(DNS_PORT))
        .replace("@CREDENTIAL_TARGET@", CREDENTIAL_TARGET)
        .replace("@GIT_TOKENS_TARGET@", GIT_TOKENS_TARGET)
        .replace("@API_TOKENS_TARGET@", API_TOKENS_TARGET)
        .replace("@TOOLS_TARGET@", TOOLS_TARGET)
        .replace("@INJECT_TARGET@", INJECT_TARGET)
        .replace("@TOOL_CA_FILE@", TOOL_CA_FILE)
        .replace("@CA_BUNDLE@", CA_BUNDLE)
        .replace("@MCP_LOG_SETUP_TARGET@", MCP_LOG_SETUP_TARGET)
        .replace("@MCP_LOG_TARGET@", MCP_LOG_TARGET)
        .replace("@EGRESS_LOG_TARGET@", EGRESS_LOG_TARGET)
    )


# Base tools and the unprivileged "agent" user, with the host user's ids so
# the files it makes in the clone's volume and agbox's state belong to you.
SETUP_SH = _asset("setup.sh")
# Sets up the network rules and the outbound proxy as root, then runs
# everything as the agent user.
ENTRYPOINT_SH = _asset("entrypoint.sh")
# Makes the certificate the proxy shows for security.api_tokens' hosts.
CERTIFICATE_SH = _asset("certificate.sh")
# Run by the workspace helper, mounted from the state folder (not in the image).
WORKSPACE_SH = _asset("workspace.sh")


def compose_file(config: Config, agent: Agent) -> Path:
    return config.state_dir / f"compose.{agent.name}.yaml"


def _home_volumes(config: Config, agent: Agent) -> list[tuple[str, str | None]]:
    """The agent's home volumes: (name in the compose file, fixed Docker name
    or None). With global settings one home (settings, history) serves every
    folder, so the volume has a name of its own."""
    found = []
    for index in range(len(agent.home_dirs)):
        volume = f"{agent.name}-home" + (f"-{index}" if index else "")
        fixed = f"{app_name()}-global-{volume}" if config.is_global else None
        found.append((volume, fixed))
    return found


def home_volume_names(config: Config, agent: Agent) -> list[str]:
    """The Docker names of the agent's home volumes (its settings, history)."""
    return [
        fixed or f"{project_name(config)}_{volume}"
        for volume, fixed in _home_volumes(config, agent)
    ]


def image_name(config: Config, agent: Agent) -> str:
    return f"agbox/{config.image_prefix}-{agent.name}:latest"


def project_name(config: Config) -> str:
    # Its own compose project, never the one of the app in the same folder,
    # nor another folder's of the same name.
    return f"agbox-{config.folder_id}"


def write_all(
    config: Config,
    agent: Agent,
    dockerfile_text: str | None,
    networks: list[str],
    git_identity: dict[str, str] | None = None,
    gateways: list[str] | None = None,
    memory: int | None = None,
    token: str | None = None,
    git: access.Setup | None = None,
    ssh_client_key: str | None = None,
    api_tokens: list[str] | None = None,
    tool_tokens: list[str] | None = None,
    inject_secrets: dict[str, str] | None = None,
    covered: workspace.Covered | None = None,
    setup_image: str = "",
    busy: bool = False,
) -> Path:
    """Write the generated files. dockerfile_text=None keeps the existing
    Dockerfile; `memory`: Docker's total, in bytes, to limit the sandbox to a
    share of (None: no limit); `token`: the agent's, to mount for the proxy
    (None: a file the sandbox won't start from, such as the build's); `git`:
    what the folder's remotes get (their tokens, rewrites, host keys);
    `ssh_client_key`: with `agbox enable ssh --app-login`, the public key
    your ssh logs in to the sandbox's sshd with;
    `api_tokens`: the "user:token" of each of config.api(agent)'s hosts, in
    its order, to mount for the proxy; `tool_tokens`: likewise of
    config.tools' hosts; `inject_secrets`: security.inject's by `auth` name;
    `covered`: what `hidden` and `replace`
    cover in the clones (None: worked out for the folders' checkouts);
    `setup_image`, `busy`: for sandbox.setup (projectsetup.text)."""
    kind = _kind(agent, token)
    state = config.state_dir
    state.mkdir(parents=True, exist_ok=True)
    if state.is_symlink():
        raise ConfigError(f"{state} is a symbolic link; remove it and start again")
    _write(state / "empty", "")
    _write(state / "setup.sh", SETUP_SH)
    _write(state / "entrypoint.sh", ENTRYPOINT_SH)
    _write(state / "certificate.sh", CERTIFICATE_SH)
    _write(state / "proxy.py", PROXY_PY)
    _write(state / "mcplog.py", MCPLOG_PY)
    _write(state / "inject.py", INJECT_PY)
    _write(state / "imap.py", IMAP_PY)
    _write(state / "fetch.py", FETCH_PY)
    _write(state / "project_setup.py", PROJECT_SETUP_PY)
    _write(state / "ssh_session.py", SSH_SESSION_PY)
    _write(state / "workspace.sh", WORKSPACE_SH)
    for file, text in skill_files(agent).items():
        path = skills_folder(config, agent) / file
        path.parent.mkdir(parents=True, exist_ok=True)
        _write(path, text)
    proposals = proposal.folder(config)
    if proposals.is_symlink():
        raise ConfigError(f"{proposals} is a symbolic link; remove it and start again")
    proposals.mkdir(mode=0o700, exist_ok=True)
    # The state folder is the image's build context: leave out what the
    # agent writes, the tokens copied for a start, and the SSH apps' state.
    ignored = [
        proposal.FOLDER_NAME,
        "credentials",
        "standin",
        "ssh_authorized_keys",
        "ssh.lock",
        "ssh-started-*",
        "ssh-checked-*",
        "workspace",
        projectsetup.FILE_NAME,
    ]
    _write(state / ".dockerignore", "".join(f"{line}\n" for line in ignored))
    managed = managed_files(config, agent, kind)
    if managed is not None:
        folder, _, files = managed
        if folder.is_symlink():
            raise ConfigError(f"{folder} is a symbolic link; remove it and start again")
        folder.mkdir(parents=True, exist_ok=True)
        # One that is no longer wanted (agent.mcp removed) must not linger;
        # only the agent's own names: another run may be writing there.
        for known in (agent.managed_settings, agent.managed_mcp):
            if known and PurePosixPath(known).name not in files:
                (folder / PurePosixPath(known).name).unlink(missing_ok=True)
        for name, text in files.items():
            _write(folder / name, text)
    if config.ssh == SSH_APP_LOGIN and ssh_client_key is not None:
        # From agbox's state, which Docker Desktop shares (~/.config/agbox
        # as a whole needn't be).
        _write(ssh_authorized_file(config), ssh_client_key)
    if token is not None:
        assert kind is not None
        given = chatgptlogin.parse(token).for_proxy() if kind.login else token
        private.write(credential_file(config, agent), given + "\n")
        if agent.credential and agent.credential.opened:
            private.write(
                standin_file(config, agent), chatgptlogin.standin(kind, token)
            )
    if git is not None and git.tokens:
        shutil.rmtree(git_token_folder(config), ignore_errors=True)
        for number, route in enumerate(git.tokens, 1):
            private.write(git_token_folder(config) / str(number), route.secret + "\n")
    if api_tokens is not None:
        assert len(api_tokens) == len(config.api(agent.name))
        shutil.rmtree(api_token_folder(config), ignore_errors=True)
        for number, secret in enumerate(api_tokens, 1):
            private.write(api_token_folder(config) / str(number), secret + "\n")
    if tool_tokens is not None and config.tools:
        private.write(tools_file(config), tools_setup(config, tool_tokens))
    if inject_secrets is not None and config.site_hosts:
        private.write(inject_file(config), inject_setup(config, inject_secrets))
    if config.setup:
        _write(projectsetup.file(config), projectsetup.text(config, setup_image, busy))
    if config.outbound == "strict":
        egress.prepare(config)
    if mcplog.servers(config, agent.name):
        mcplog.prepare(config)
        private.write(mcp_log_setup_file(config), mcplog.setup(config, agent.name))
    if dockerfile_text is not None:
        _write(state / f"{agent.name}.Dockerfile", dockerfile_text)
    if git_identity is None:
        git_identity = commit_identity(config)
    path = compose_file(config, agent)
    _write(
        path,
        compose_yaml(
            config,
            agent,
            networks,
            git_identity,
            gateways or [],
            memory,
            git,
            covered,
            kind,
            inject_environment(config, inject_secrets or {}),
        ),
    )
    return path


def _kind(agent: Agent, token: str | None) -> CredentialKind | None:
    """The kind of the agent's stored token; None without one."""
    if token is None or agent.credential is None:
        return None
    kind = agent.credential.kind_of(token)
    if kind is None:
        raise ConfigError(
            f"{agent.title}'s stored token is not a "
            f"{agent.credential.accepted()}: {agent.credential.how_to_get}"
        )
    return kind


def write_workspace_script(config: Config) -> Path:
    """The workspace helper's script in the state folder, written anew."""
    path = config.state_dir / "workspace.sh"
    config.state_dir.mkdir(parents=True, exist_ok=True)
    _write(path, WORKSPACE_SH)
    return path


def dockerfile(
    config: Config,
    agent: Agent,
    base: str,
    base_id: str | None = None,
    values: dict[str, str] | None = None,
    version: str | None = None,
) -> tuple[str, str]:
    """The Dockerfile and its recipe hash. Everything the image depends on is
    in the text (base image id, host values, the agent's version), so a
    changed hash means the image is out of date."""
    values = values or {}
    lines = [
        f"# {HEADER}",
        f"FROM {base}",
        "USER root",
        "ARG AGBOX_UID=1000",
        "ARG AGBOX_GID=1000",
        "COPY setup.sh /tmp/agbox-setup.sh",
        "RUN sh /tmp/agbox-setup.sh && rm /tmp/agbox-setup.sh",
        "COPY entrypoint.sh /usr/local/bin/agbox-entrypoint",
        "COPY certificate.sh /usr/local/bin/agbox-certificate",
        "COPY proxy.py /usr/local/bin/agbox-proxy",
        "COPY mcplog.py /usr/local/bin/agbox_mcplog.py",
        "COPY inject.py /usr/local/bin/agbox_inject.py",
        "COPY imap.py /usr/local/bin/agbox_imap.py",
        "COPY fetch.py /usr/local/bin/agbox-fetch",
        "COPY project_setup.py /usr/local/bin/agbox-project-setup",
        "RUN chmod 755 /usr/local/bin/agbox-entrypoint /usr/local/bin/agbox-proxy "
        "/usr/local/bin/agbox-certificate /usr/local/bin/agbox-fetch "
        "/usr/local/bin/agbox-project-setup "
        "&& chmod 644 /usr/local/bin/agbox_mcplog.py /usr/local/bin/agbox_inject.py "
        "/usr/local/bin/agbox_imap.py",
    ]
    if config.site_hosts:
        # certutil: browsers trust a certificate from a store of their own.
        lines += [
            "",
            "# security.inject, limits: for browsers to trust the proxy's certificate",
            "RUN if command -v apt-get >/dev/null 2>&1; then apt-get update "
            "&& apt-get install -y --no-install-recommends libnss3-tools "
            "&& rm -rf /var/lib/apt/lists/*; else apk add --no-cache nss-tools; fi",
        ]
    if config.ssh:
        lines += ["", "# agbox enable ssh: what SSH apps connect to", *_ssh_steps()]
    if values:
        lines += ["", f"# sandbox.host_values: from {CONFIG_NAME}, read on the host"]
        for name, value in values.items():
            lines.append(f"ARG {name}={json.dumps(value)}")
            lines.append(f"LABEL agbox.value.{name}={json.dumps(value)}")
    if config.install:
        lines += ["", f"# sandbox.install: from {CONFIG_NAME}"]
        for command in config.install:
            lines += _run_step(command)
    # After those, so that an upgrade doesn't run them again.
    lines += ["", f"# {agent.title}", "RUN set -e; " + agent.install_command(version)]
    if version:
        lines.append(f'LABEL {VERSION_LABEL}="{version}"')
    # The agent never holds capabilities, and Linux refuses to start a program
    # that carries file capabilities it cannot get (e.g. Sail's php binary):
    # strip them, so such programs simply run without.
    lines += [
        "",
        "RUN getcap -r /usr /bin /sbin /lib /opt 2>/dev/null | awk '{print $1}' | "
        "sort -u"
        ' | while read -r file; do setcap -r "$file" 2>/dev/null || true; done'
        " && ! getcap -r /usr /bin /sbin /lib /opt 2>/dev/null | grep -q .",
    ]
    dirs = " ".join([HOME] + [f"{HOME}/{d}" for d in agent.home_dirs])
    lines += ["", f'RUN mkdir -p {dirs} && chown -R "$AGBOX_UID:$AGBOX_GID" {HOME}']
    for key, value in agent.env.items():
        lines.append(f"ENV {key}={json.dumps(value)}")
    lines += [
        f'LABEL agbox.image-format="{IMAGE_FORMAT}"',
        f"LABEL agbox.base-id={json.dumps(base_id or '')}",
        f"ENV HOME={HOME}",
        "ENV AGBOX=1",
        f"ENV AGBOX_AGENT={agent.name}",
        "USER agent",
        f"WORKDIR {HOME}",
        'ENTRYPOINT ["agbox-entrypoint"]',
        "CMD " + json.dumps(agent.command),
    ]
    body = "\n".join(lines) + "\n"
    recipe = body + SETUP_SH + ENTRYPOINT_SH + PROXY_PY + MCPLOG_PY + FETCH_PY
    recipe += PROJECT_SETUP_PY + CERTIFICATE_SH + INJECT_PY + IMAP_PY
    if config.ssh:
        recipe += SSH_SESSION_PY
    digest = hashlib.sha256(recipe.encode()).hexdigest()[:16]
    return body + f'LABEL agbox.recipe="{digest}"\n', digest


def setup_image_name(agent: Agent) -> str:
    """The image `agbox token setup` runs the agent's setup command in: one
    per agent, the same for every folder."""
    return f"agbox/{app_name()}-token-setup-{agent.name}:latest"


def setup_dockerfile(agent: Agent) -> tuple[str, str]:
    """setup_image_name's Dockerfile and recipe hash: agbox's default base
    with its base tools and the agent's CLI, nothing of any folder's
    settings (no sandbox.image, sandbox.install or host values), so a
    folder's image never runs while a token is printed."""
    lines = [
        f"# {HEADER}",
        "# agbox token setup: the agent's CLI alone.",
        f"FROM {DEFAULT_IMAGE}",
        "USER root",
        "COPY setup.sh /tmp/agbox-setup.sh",
        "RUN sh /tmp/agbox-setup.sh && rm /tmp/agbox-setup.sh",
        "RUN set -e; " + agent.install_command(),
        *(f"ENV {key}={json.dumps(value)}" for key, value in agent.env.items()),
        f"ENV HOME={HOME}",
        "USER agent",
        f"WORKDIR {HOME}",
    ]
    if agent.credential is not None and agent.credential.setup_file:
        # Where the login is left, which must be there already.
        folder = PurePosixPath(HOME, agent.credential.setup_file).parent
        lines.append(f"RUN mkdir -p {folder}")
    body = "\n".join(lines) + "\n"
    digest = hashlib.sha256((body + SETUP_SH).encode()).hexdigest()[:16]
    return body + f'LABEL agbox.recipe="{digest}"\n', digest


def write_setup_context(agent: Agent) -> Path:
    """setup_dockerfile's build context, written anew in agbox's cache: the
    Dockerfile and setup.sh, nothing else."""
    context = cache_dir() / "token-setup" / agent.name
    shutil.rmtree(context, ignore_errors=True)
    context.mkdir(parents=True)
    text, _ = setup_dockerfile(agent)
    _write(context / "Dockerfile", text)
    _write(context / "setup.sh", SETUP_SH)
    return context


def _ssh_steps() -> list[str]:
    """sshd for SSH apps: run by the agent user itself, only ever through
    `docker exec` (no port), every session through agbox-ssh-session."""
    settings = [
        f"HostKey {SSH_DIR}/host_ed25519",
        f"AuthorizedKeysFile {SSH_AUTHORIZED_TARGET}",
        "AuthenticationMethods publickey",
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication no",
        "UsePAM no",
        "PidFile none",
        "StrictModes no",
        "PermitUserEnvironment no",
        "AllowTcpForwarding no",
        "AllowStreamLocalForwarding no",
        "AllowAgentForwarding no",
        "X11Forwarding no",
        "PermitTunnel no",
        "DisableForwarding yes",
        "ForceCommand python3 -I /usr/local/bin/agbox-ssh-session",
    ]
    config_lines = " ".join(json.dumps(line) for line in settings)
    return [
        "RUN if command -v apt-get >/dev/null 2>&1; then"
        " apt-get update && apt-get install -y --no-install-recommends"
        " openssh-server && rm -rf /var/lib/apt/lists/*;"
        " else apk add --no-cache openssh-server openssh-sftp-server; fi",
        "COPY ssh_session.py /usr/local/bin/agbox-ssh-session",
        f"RUN mkdir -p {SSH_DIR} /run/sshd"
        " && chmod 755 /usr/local/bin/agbox-ssh-session"
        " && sftp=$(for p in /usr/lib/openssh/sftp-server /usr/lib/ssh/sftp-server;"
        ' do [ -x "$p" ] && echo "$p" && break; done)'
        ' && [ -n "$sftp" ]'
        f' && printf "%s\\n" "$sftp" > {SSH_DIR}/sftp-server'
        f" && printf '%s\\n' {config_lines}"
        f' "Subsystem sftp $sftp" > {SSH_DIR}/sshd_config'
        f" && ssh-keygen -q -t ed25519 -N '' -f {SSH_DIR}/host_ed25519"
        f' && chown "$AGBOX_UID:$AGBOX_GID" {SSH_DIR}/host_ed25519',
    ]


def git_token_folder(config: Config) -> Path:
    """Where the remotes' tokens are copied at each start, mounted for the
    proxy and removed once no sandbox of the folder runs."""
    return config.state_dir / "credentials" / "git"


def ssh_authorized_file(config: Config) -> Path:
    """The public key your ssh logs in to the sandbox's sshd with
    (`agbox enable ssh --app-login`), copied where it is mounted from."""
    return config.state_dir / "ssh_authorized_keys"


def api_token_folder(config: Config) -> Path:
    """Where remote MCP servers' tokens are copied at each start, mounted for the proxy
    and removed once no sandbox of the folder runs."""
    return config.state_dir / "credentials" / "api"


def tools_file(config: Config) -> Path:
    """What the proxy needs for security.api_tokens, tokens included, copied
    at each start like the others and removed with them."""
    return config.state_dir / "credentials" / "tools.json"


def tools_setup(config: Config, secrets: list[str]) -> str:
    """tools_file's text (sandbox_proxy.tools), from the "user:token" of each
    of config.tools' hosts, in its order."""
    return json.dumps(
        {
            tool.host: {
                "header": tool.header_line(secret),
                "methods": tool.methods,
                "paths": tool.paths,
            }
            for tool, secret in zip(config.tools.values(), secrets, strict=True)
        }
    )


def inject_file(config: Config) -> Path:
    """What the proxy needs for security.inject, secrets included, copied at
    each start like the others and removed with them."""
    return config.state_dir / "credentials" / "inject.json"


def _is_totp(config: Config, name: str, secret: str) -> bool:
    return config.auth[name].kind == KIND_TOTP or sandbox_inject.is_totp(secret)


def inject_setup(config: Config, secrets: dict[str, str]) -> str:
    """inject_file's text (sandbox_proxy.inject_sites)."""
    return json.dumps(
        {
            "secrets": {
                name: {
                    "placeholder": inject_placeholder(
                        name, _is_totp(config, name, secret)
                    ),
                    "value": secret,
                    "totp": _is_totp(config, name, secret),
                }
                for name, secret in secrets.items()
                if name != INJECT_MASTER
            },
            # What passwords are made from, and the names never made one for.
            "created": (
                {"master": secrets[INJECT_MASTER], "taken": list(config.auth)}
                if config.creates
                else None
            ),
            "rules": [asdict(rule) for rule in config.injected],
            "mailboxes": {host: asdict(box) for host, box in config.mailboxes.items()},
            "limits": {host: asdict(limit) for host, limit in config.limited.items()},
        }
    )


def inject_environment(config: Config, secrets: dict[str, str]) -> dict[str, str]:
    """The placeholders, now that the secrets say which are 2FA codes."""
    return {
        inject_variable(name): inject_placeholder(name, _is_totp(config, name, secret))
        for name, secret in secrets.items()
        if name != INJECT_MASTER
    }


def mcp_log_setup_file(config: Config) -> Path:
    """What the proxy needs to log MCP calls, copied at each start like the
    tokens and removed with them."""
    return config.state_dir / "credentials" / "mcp-log.json"


def credential_file(config: Config, agent: Agent) -> Path:
    """Where the agent's token waits, on this machine, to be mounted."""
    return config.state_dir / "credentials" / agent.name


def standin_file(config: Config, agent: Agent) -> Path:
    """The login file without secrets the agent gets (Credential.opened)."""
    return config.state_dir / "standin" / agent.name


def skills_folder(config: Config, agent: Agent) -> Path:
    return config.state_dir / "skills" / agent.name


def skill_files(agent: Agent) -> dict[str, str]:
    """agbox's skills for the agent: path in its skills folder -> text."""
    found = {}
    for name, text in SKILLS.items():
        call = agent.skill_sign + name
        if agent.skill_sign != "/":  # it doesn't fill in Claude's $ARGUMENTS
            text = text.replace(
                "$ARGUMENTS", f"what follows `{call}` in the message that started it"
            )
        found[f"{name}/SKILL.md"] = _SKILL_CALL.sub(lambda _: agent.skill_sign, text)
        if _USER_ONLY in text:
            found[f"{name}/agents/openai.yaml"] = _CODEX_USER_ONLY
    return found


def managed_files(
    config: Config, agent: Agent, kind: CredentialKind | None = None
) -> tuple[Path, str, dict[str, str]] | None:
    """(folder on the host, folder in the sandbox, file name -> text) of what
    the agent reads as an administrator's: its managed settings, and its
    managed MCP servers when agent.mcp names it (with agbox's defaults for that
    file, which are there without it too). None: nothing to write. The
    folder is mounted read-only, so a change applies at the next start
    without a rebuild and the agent can read the files but never change
    them. `kind`: the stored token's (agent_settings)."""
    files: dict[str, str] = {}
    folders: set[str] = set()
    settings = agent_settings(config, agent, kind)
    documents: dict[str, dict] = {}
    entries = config.mcp_servers(agent.name)
    if agent.managed_mcp and agent.managed_mcp_defaults:
        documents[agent.managed_mcp] = agent.managed_mcp_defaults
    if agent.managed_mcp and entries is not None:
        logged = mcplog.servers(config, agent.name)
        servers = {
            name: mcp_proxied(entry, name if name in logged else None)
            for name, entry in entries.items()
        }
        documents[agent.managed_mcp] = {
            **agent.managed_mcp_defaults,
            **agent.mcp_file(servers),
        }
        if agent.mcp_settings:
            passed = tuple(dict.fromkeys([*MCP_VARIABLES, *config.tool_environment]))
            # In place of any that agent.settings lists: these are the only ones.
            settings = {
                **settings,
                **agent.mcp_settings(servers, config.environment, passed),
            }
    if agent.managed_settings and settings:
        documents[agent.managed_settings] = settings
    for file, document in documents.items():
        path = PurePosixPath(file)
        files[path.name] = (
            tomltext.dumps(document)
            if path.suffix == ".toml"
            else json.dumps(document, indent=2, sort_keys=True) + "\n"
        )
        folders.add(str(path.parent))
    if not files:
        return None
    assert len(folders) == 1, f"{agent.name}: managed files in more than one folder"
    return config.state_dir / "managed" / agent.name, folders.pop(), files


def agent_settings(
    config: Config, agent: Agent, kind: CredentialKind | None = None
) -> dict:
    """agbox's defaults for the agent, with agbox.yaml's agent.settings on top
    and agent.env in its settings' environment.
    With `agbox enable ssh`, the proxy's address and the placeholder of the
    stored token's `kind` too: an SSH app starts the agent with its own."""
    settings = _merge(agent.default_settings, config.agent_settings.get(agent.name, {}))
    if config.environment:
        # agent.env reaches the agent's process and what it runs alone, never
        # the container's environment: root's set-up (the firewall) and the
        # proxy never see it. config.load refuses agent.env for an agent
        # without settings_env.
        assert agent.settings_env, f"{agent.name}: agent.env needs settings_env"
        settings = _merge(settings, _nested(agent.settings_env, config.environment))
    credential = agent.credential
    if (
        config.ssh
        and credential
        and credential.base_url_variable
        and agent.settings_env
    ):
        env = {credential.base_url_variable: f"http://127.0.0.1:{CREDENTIAL_PORT}"}
        if kind is not None:
            env[kind.variable] = kind.placeholder
        settings = _merge(settings, _nested(agent.settings_env, env))
    return settings


def _nested(path: tuple[str, ...], value: dict) -> dict:
    """`value` at `path` in otherwise empty settings."""
    for key in reversed(path):
        value = {key: value}
    return value


def _merge(base: dict, extra: dict) -> dict:
    result = dict(base)
    for key, value in extra.items():
        result[key] = (
            _merge(result[key], value)
            if isinstance(result.get(key), dict) and isinstance(value, dict)
            else value
        )
    return result


def compose_yaml(
    config: Config,
    agent: Agent,
    networks: list[str],
    git_identity: dict[str, str],
    gateways: list[str] | None = None,
    memory: int | None = None,
    git: access.Setup | None = None,
    covered: workspace.Covered | None = None,
    kind: CredentialKind | None = None,
    placeholders: dict[str, str] | None = None,
) -> str:
    """The compose file. `covered`: what the clones' `hidden` and `replace`
    cover (None: worked out here, for the folder's checkout); `kind`: the
    stored token's (None: the sandbox's proxy refuses to start);
    `placeholders`: inject_environment's, once the secrets are read."""
    root = str(config.root)
    if covered is None:
        covered = workspace.sandbox_covered(config, None)
    empty = str(config.state_dir / "empty")

    def over(target: Path, source: str) -> dict:
        return {
            "type": "bind",
            "source": source,
            "target": str(target),
            "read_only": True,
        }

    # The clone, at the folder's own path; this machine's folder is not
    # mounted at all. Added projects, each its own clone at its own path,
    # under the same covers below. A folder of repositories has no clone of
    # its own: only its projects' (inside it) and its rules file are there.
    volumes: list[dict] = [
        {"type": "volume", "source": c.compose_key, "target": str(c.root)}
        for c in workspace.clones(config)
    ]
    volumes += [over(f, empty) for f in covered.files]
    volumes += [
        {"type": "tmpfs", "target": str(d), "tmpfs": {"mode": 0o1777}}
        for d in covered.dirs
    ]
    volumes += [over(t, str(s)) for t, s in covered.replaced.items()]
    # sandbox.mounts: folders of this machine, read-only at their own path
    # (config.mount_refused keeps them out of the clones and away from
    # credentials, the system and agbox's own).
    volumes += [over(mount, str(mount)) for mount in config.mounts]
    # The project's rules for agents: this machine's copy, read-only over the
    # clone's, so an agent can't rewrite its own, and a change reaches it only
    # once you take it in here; a link is left alone (it could point at a
    # file of the host's). An added project's rules likewise.
    for folder in config.folders:
        rules = folder.root / RULES_NAME
        if not folder.is_global and rules.is_file() and not rules.is_symlink():
            volumes.append(
                {
                    "type": "bind",
                    "source": str(rules),
                    "target": str(rules),
                    "read_only": True,
                }
            )
    # The whole folder, not the file: a file mount keeps the file it found, so
    # a sandbox still running would hold on to settings since replaced.
    managed = managed_files(config, agent, kind)
    if managed is not None:
        source, target, _ = managed
        volumes.append(
            {
                "type": "bind",
                "source": str(source),
                "target": target,
                "read_only": True,
            }
        )
    if agent.skills_dir:
        volumes.append(
            {
                "type": "bind",
                "source": str(skills_folder(config, agent)),
                "target": SKILLS_TARGET,
                "read_only": True,
            }
        )
    if config.setup:
        # Run by the entrypoint as the agent's user, never as root.
        volumes.append(
            over(Path(sandbox_project_setup.TARGET), str(projectsetup.file(config)))
        )
    # Where the agent writes what it proposes for this sandbox: the one
    # writable folder of agbox's state, read on this machine only as a
    # proposal you are asked about (see proposal.py).
    volumes.append(
        {
            "type": "bind",
            "source": str(proposal.folder(config)),
            "target": proposal.MOUNT_TARGET,
        }
    )
    if workspace.ww_used(config):
        # ww's state for the sandbox's side, kept on this machine for ww here
        # to read as a peer (never to run anything from), and the task cards
        # ww here hands it, read-only.
        volumes.append(
            {
                "type": "bind",
                "source": str(workspace.ww_store(config)),
                "target": f"{root}/{workspace.WW_DIR}",
            }
        )
        volumes.append(
            {
                "type": "bind",
                "source": str(workspace.ww_cards(config)),
                "target": workspace.WW_CARDS_TARGET,
                "read_only": True,
            }
        )
    # The clones' volumes: made by the workspace helper before every start;
    # without one the start fails rather than run on an empty volume.
    home_volumes: dict[str, dict] = {
        clone.compose_key: {"name": clone.volume, "external": True}
        for clone in workspace.clones(config)
    }
    for (volume, global_name), d in zip(
        _home_volumes(config, agent), agent.home_dirs, strict=True
    ):
        home_volumes[volume] = {"name": global_name} if global_name else {}
        volumes.append({"type": "volume", "source": volume, "target": f"{HOME}/{d}"})

    environment: dict[str, str] = {
        # Never agent.env: the agent's managed settings hold it
        # (agent_settings), so root's set-up and the proxy don't see it.
        **terminal_environment(),
        **git_identity,
        # For the project's own scripts: "you are in an agbox sandbox"
        # (documentation/AGBOX.md). The other AGBOX_ names are agbox's own.
        "AGBOX": "1",
        **(
            {"AGBOX_SKILLS_DIR": f"{HOME}/{agent.skills_dir}"}
            if agent.skills_dir
            else {}
        ),
        # security.host_ports: the firewall lets the agent reach these TCP
        # ports of this machine, and nothing else of it (entrypoint.sh).
        "AGBOX_HOST_PORTS": " ".join(map(str, config.host_ports)),
        # Always isolated: only commits reach the host (documentation/AGBOX.md).
        "AGBOX_WORKSPACE": "isolated",
        # The folder to exchange files with the user in (documentation/AGBOX.md);
        # a folder of repositories has one in each project.
        **({"AGBOX_SHARED": str(config.root / config.shared)} if config.cloned else {}),
        # sandbox.projects: NAME=PATH per added project, one a line.
        **({"AGBOX_PROJECTS": projects.environment(config)} if config.projects else {}),
        **(
            {
                "WW_SIDE": workspace.ww_side(config),
                "AGBOX_WW_CARDS": workspace.WW_CARDS_TARGET,
            }
            if workspace.ww_used(config)
            else {}
        ),
        "AGBOX_OUTBOUND": config.outbound,
        # The gateways of the networks joined (the host's way in), blocked
        # but for host_ports: the sandbox sees only its default route's.
        "AGBOX_GATEWAYS": " ".join(gateways or []),
    }
    credential = agent.credential
    if credential is not None:
        # The agent holds a placeholder and calls the proxy; the token stays
        # with the proxy's user. Without a kind (no token given), the proxy
        # stops at the start, and so does the sandbox.
        if kind is not None:
            environment["AGBOX_CREDENTIAL_HEADER"] = kind.header
        environment["AGBOX_CREDENTIAL_HOST"] = credential.host_of(kind)
        environment["AGBOX_CREDENTIAL_PATHS"] = " ".join(credential.paths_of(kind))
        stored_login = f"{HOME}/{credential.stored_login}"
        if credential.opened:
            # It calls its API's own address, through the proxy, which ends
            # the connection; its login file is one without secrets, over any
            # it had, and it can't put another there.
            environment["AGBOX_CREDENTIAL_OPENED"] = "1"
            environment["CODEX_CA_CERTIFICATE"] = CA_BUNDLE
            volumes.append(over(Path(stored_login), str(standin_file(config, agent))))
        else:
            environment[credential.base_url_variable] = (
                f"http://127.0.0.1:{CREDENTIAL_PORT}"
            )
            if kind is not None:
                environment[kind.variable] = kind.placeholder
            environment["AGBOX_STORED_LOGIN"] = stored_login
        volumes.append(
            {
                "type": "bind",
                "source": str(credential_file(config, agent)),
                "target": CREDENTIAL_TARGET,
                "read_only": True,
            }
        )
    if config.ssh == SSH_APP_LOGIN:
        # The key your ssh logs in with to the sandbox's own sshd.
        volumes.append(
            {
                "type": "bind",
                "source": str(ssh_authorized_file(config)),
                "target": SSH_AUTHORIZED_TARGET,
                "read_only": True,
            }
        )
    if git is not None and git.rewrites:
        # Set up as root at the start, in the system's git config.
        environment["AGBOX_GIT_REWRITES"] = "\n".join(
            f"{target} {prefix}" for target, prefix in git.rewrites
        )
    if git is not None and git.tokens:
        # The proxy's git port passes these repositories' requests only.
        environment["AGBOX_GIT_REPOS"] = " ".join(r.text for r in git.tokens)
        volumes.append(
            {
                "type": "bind",
                "source": str(git_token_folder(config)),
                "target": GIT_TOKENS_TARGET,
                "read_only": True,
            }
        )
    api = config.api(agent.name)
    if api:
        # The proxy's API port passes these hosts' requests only (remote MCP
        # servers with `auth:`), the methods given, each with the token of the
        # same number.
        environment["AGBOX_API_HOSTS"] = " ".join(
            f"{a.host}:{a.send}:{','.join(a.methods)}" for a in api.values()
        )
        volumes.append(
            {
                "type": "bind",
                "source": str(api_token_folder(config)),
                "target": API_TOKENS_TARGET,
                "read_only": True,
            }
        )
    if config.tools:
        # The proxy opens these hosts' HTTPS connections to add their tokens,
        # with a certificate the entrypoint makes; the tools hold placeholders.
        environment["AGBOX_TOOL_HOSTS"] = " ".join(config.tools)
        environment.update(config.tool_environment)
        if GITHUB_API in config.tools and git is not None and git.github:
            environment["GH_REPO"] = git.github
        volumes.append(
            {
                "type": "bind",
                "source": str(tools_file(config)),
                "target": TOOLS_TARGET,
                "read_only": True,
            }
        )
    if config.site_hosts:
        # As for config.tools; the sandbox holds placeholders here too.
        environment["AGBOX_INJECT_HOSTS"] = " ".join(config.site_hosts)
        environment.update(config.tool_environment)
        environment.update(placeholders or {})
        volumes.append(
            {
                "type": "bind",
                "source": str(inject_file(config)),
                "target": INJECT_TARGET,
                "read_only": True,
            }
        )
    if mcplog.servers(config, agent.name):
        # Written by root and the proxy alone (see MCP_LOG_TARGET).
        environment["AGBOX_MCP_LOG"] = config.mcp_log
        volumes += [
            {
                "type": "bind",
                "source": str(mcp_log_setup_file(config)),
                "target": MCP_LOG_SETUP_TARGET,
                "read_only": True,
            },
            {
                "type": "bind",
                "source": str(mcplog.folder(config)),
                "target": MCP_LOG_TARGET,
            },
        ]
    service = {
        "build": {
            # Absolute: compose runs with the settings folder as its project
            # directory.
            "context": str(config.state_dir),
            "dockerfile": f"{agent.name}.Dockerfile",
            "args": {"AGBOX_UID": str(os.getuid()), "AGBOX_GID": str(os.getgid())},
        },
        "image": image_name(config, agent),
        # The clone sits at the folder's path on the host, so absolute paths
        # and sibling paths work the same inside.
        "working_dir": root,
        "stdin_open": True,
        "tty": True,
        # Starts as root only to set up the network block, then drops to the
        # agent user for good (see entrypoint.sh).
        "user": "0:0",
        "entrypoint": ["/usr/local/bin/agbox-entrypoint"],
        "security_opt": ["no-new-privileges:true"],
        "cap_drop": ["ALL"],
        "cap_add": capabilities(config),
        # Enough for any build or test run; stops a fork bomb from freezing
        # Docker's VM (or a Linux host).
        "pids_limit": PIDS_LIMIT,
        "environment": environment,
        "volumes": volumes,
    }
    strict = config.outbound == "strict"
    if strict or (credential is not None and credential.opened):
        # Set on the container, so `agbox bash` sessions get them too. With
        # open outbound only HTTPS goes through the proxy, for the agent's
        # API connections (above); it passes the others on as they are.
        proxy = f"http://127.0.0.1:{PROXY_PORT}"
        no_proxy = ",".join(
            [
                "localhost",
                "127.0.0.1",
                "::1",
                *config.service_names,
                # Reached directly, at the ports the firewall opens: the proxy
                # refuses this machine.
                *([HOST_NAME] if config.host_ports else []),
            ]
        )
        for name in ("HTTPS_PROXY", "https_proxy"):
            environment[name] = proxy
        environment["NO_PROXY"] = environment["no_proxy"] = no_proxy
    if strict:
        environment["HTTP_PROXY"] = environment["http_proxy"] = proxy
        volumes += [
            {
                "type": "bind",
                "source": str(outbound.published_dir(config)),
                "target": outbound.MOUNT_TARGET,
                "read_only": True,
            },
            # Written by root and the proxy alone (see EGRESS_LOG_TARGET).
            {
                "type": "bind",
                "source": str(egress.folder(config)),
                "target": EGRESS_LOG_TARGET,
            },
        ]
    if config.host_ports:
        # This machine's name on Linux too (Docker Desktop has it already).
        service["extra_hosts"] = [f"{HOST_NAME}:host-gateway"]
    if config.memory:
        service["mem_limit"] = config.memory  # sandbox.memory, as you set it
    elif memory:
        service["mem_limit"] = f"{int(memory * MEMORY_SHARE) // 2**20}m"

    document = {
        "name": project_name(config),
        "services": {agent.name: service},
        "volumes": home_volumes,
    }
    if networks:
        keys = [f"net{index}" for index in range(len(networks))]
        service["networks"] = keys
        document["networks"] = {
            key: {"external": True, "name": name}
            for key, name in zip(keys, networks, strict=True)
        }
    body = yaml.safe_dump(_escape(document), sort_keys=False, default_flow_style=False)
    return f"# {HEADER}\n{body}"


def capabilities(config: Config) -> list[str]:
    """What root needs while the entrypoint sets this sandbox up: the
    firewall is always set up."""
    return [*START_CAPABILITIES, *FIREWALL_CAPABILITIES, *FILE_CAPABILITIES]


def terminal_environment() -> dict[str, str]:
    """The variables naming this machine's terminal, those that are set."""
    return {
        name: os.environ[name] for name in TERMINAL_VARIABLES if os.environ.get(name)
    }


def commit_identity(config: Config) -> dict[str, str]:
    """agbox.yaml's git.identity, else the host user's, field by field."""
    identity = host_git_identity(config.root)
    for key, names in (
        ("name", ("GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME")),
        ("email", ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL")),
    ):
        if config.git_identity.get(key):
            for name in names:
                identity[name] = config.git_identity[key]
    return identity


def host_git_identity(root: Path) -> dict[str, str]:
    """Commit as the host user: their git name and email, nothing else."""
    identity = {}
    for key, names in (
        ("user.name", ("GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME")),
        ("user.email", ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL")),
    ):
        try:
            result = subprocess.run(
                ["git", "-C", str(root), "config", key], capture_output=True, text=True
            )
        except OSError:  # no git on this machine: commit as git's default
            return {}
        value = result.stdout.strip() if result.returncode == 0 else ""
        if value:
            for name in names:
                identity[name] = value
    return identity


def _run_step(command: str) -> list[str]:
    if "\n" not in command.strip():
        return [f"RUN {command.strip()}"]
    return ["RUN <<'AGBOX_STEP'", "set -e", command.strip(), "AGBOX_STEP"]


def _escape(value: Any) -> Any:
    """Compose interpolates "$" in its files; keep every value literal."""
    if isinstance(value, str):
        return value.replace("$", "$$")
    if isinstance(value, list):
        return [_escape(v) for v in value]
    if isinstance(value, dict):
        return {k: _escape(v) for k, v in value.items()}
    return value


def _write(path: Path, text: str) -> None:
    """Replace `path` with `text` atomically, never following a link there."""
    if path.is_symlink():
        raise ConfigError(f"{path} is a symbolic link; remove it and start again")
    if path.is_file() and path.read_text(encoding="utf-8") == text:
        return
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        os.fchmod(descriptor, 0o644)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        Path(temporary).replace(path)  # replaces a link itself, never its target
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
