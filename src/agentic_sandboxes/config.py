# SPDX-License-Identifier: GPL-3.0-or-later
"""agbox.yaml: only what is needed to bootstrap the sandbox, shared by
everyone who works in the folder.

agbox.local.yaml holds your own settings (agent.mcp, agent.env,
security.api_tokens, security.inject, auth, git), which win over agbox.yaml's
(security.inject's rules go beside them), and those of this machine alone
(sandbox.memory, sandbox.mounts). agbox writes the sandbox's compose file
itself: no setting passes Docker Compose through.
"""

from __future__ import annotations

import base64
import dataclasses
import errno
import hashlib
import json
import os
import re
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote, urlsplit

import yaml

from . import sandbox_imap, sandbox_inject
from .agents import AGENTS
from .errors import ConfigError
from .hidden import match as hidden_match
from .sandboxfolders import SandboxFolder
from .sandboxfolders import check as check_folders
from .sandboxfolders import parse as parse_folders

CONFIG_NAME = "agbox.yaml"
OVERRIDE_NAME = "agbox.local.yaml"

# agbox.yaml's groups, and the settings in each.
GROUPS: dict[str, tuple[str, ...]] = {
    "agent": (
        "use",
        "login",  # gone: refused with how to move on (GONE)
        "settings",
        "mcp",
        "env",
        "self_analysis",
        "upgrade",
    ),
    "sandbox": (
        "image",
        "install",
        "setup",
        "services",
        "network",  # gone: refused with how to move on (GONE)
        "host_values",
        "workspace",  # gone: refused with how to move on (GONE)
        "copy",
        "folders",
        "shared",
        "projects",
        "memory",
        "mounts",
    ),
    "security": (
        "outbound",
        "host_access",  # gone: refused with how to move on (GONE)
        "host_ports",
        "api_tokens",
        "inject",
        "limits",
        "mcp_log",
        "mcp_log_mask",
        "hidden",
        "replace",
    ),
}
KEYS = (*GROUPS, "auth", "git")
# Settings agbox no longer has, still known so that the message says how to
# move on (_workspace_gone, _login_gone, _network_gone, _host_access_gone),
# not "unknown". Each holding the value that is now always so (what
# `agbox init` wrote into every agbox.yaml) is accepted with a warning
# (_unneeded); any other value is refused.
GONE = (
    "sandbox.workspace",
    "agent.login",
    "sandbox.network",
    "security.host_access",
)
# What agbox.local.yaml holds: your own settings, which win over
# agbox.yaml's, and this machine's (MACHINE), which only it holds.
MACHINE = ("sandbox.memory", "sandbox.mounts", "sandbox.shared")
# The folder each project exchanges files with its sandbox in (Config.shared),
# and your personal sandbox's own (personal.py).
SHARED = ".agbox/shared"
PERSONAL_SHARED = "files"
# sandbox.shared: with `agbox push` and `agbox pull`, or by itself while a
# session runs (livefiles.py).
MANUAL, LIVE = "manual", "live"
OWN = (
    "agent.mcp",
    "agent.env",
    *MACHINE,
    "security.api_tokens",
    "security.inject",
    "security.limits",
    "auth",
    "git",
)
# agbox.local.yaml's `compose:`, gone (see migrate_local), and Docker
# Compose's own top-level keys, which a file from before `compose:` had at
# its top.
COMPOSE_KEY = "compose"
COMPOSE_TOP = ("services", "networks", "volumes", "configs", "secrets", "include")
# Settings that were top-level before the groups: where each lives now.
MOVED = {
    "agents": "agent.use",
    "default_agent": "agent.use",
    "agent_settings": "agent.settings",
    "self_analysis": "agent.self_analysis",
    "image": "sandbox.image",
    "install": "sandbox.install",
    "services": "sandbox.services",
    "network": "sandbox.services (joining a whole network is gone)",
    "host_values": "sandbox.host_values",
    "outbound": "security.outbound",
    "host_access": "security.host_ports",
    "hidden": "security.hidden",
    "replace": "security.replace",
}

# Settings agbox no longer has, and what to write instead.
RENAMED = {
    "agent_credentials": (
        "`agent_credentials` is gone: the agent's login is always kept on this "
        "machine (`agbox token set`); remove it"
    ),
    "agent_login": (
        "`agent_login` is gone: the agent's login is always kept on this "
        "machine (`agbox token set`); remove it"
    ),
    "ssh_key": (
        "`ssh_key` is gone: the sandbox reaches every remote over HTTPS, with a "
        "token kept on this machine. Remove it and write\n"
        "  auth:\n    deploy:\n      token: stored\n"
        "  git:\n    access:\n      origin: deploy\n"
        "(`agbox auth set deploy` stores the token)"
    ),
    "ssh_agent": (
        "`ssh_agent` is gone: the sandbox reaches every remote over HTTPS, with "
        "a token kept on this machine. Remove it and write\n"
        "  auth:\n    deploy:\n      token: stored\n"
        "  git:\n    access:\n      origin: deploy\n"
        "(`agbox auth set deploy` stores the token)"
    ),
    "ssh_agent_socket": (
        "`ssh_agent_socket` is gone: the sandbox reaches every remote over "
        "HTTPS, with a token of `auth`; remove it"
    ),
    "git_identity": (
        "`git_identity` is now `identity` under `git`: write\n"
        "  git:\n    identity:\n      name: …\n      email: …"
    ),
}
# A token's user name, as `user:` gives it (an email included).
USER_NAME = re.compile(r"[^\s:]+")
# An `auth` entry's name.
AUTH_NAME = re.compile(r"[A-Za-z0-9_-]+")
# What `token:` may say: where the token comes from. `stored`: kept by agbox
# on this machine (`agbox auth set`); else a password manager's reference
# (providers.manager_of), read at each start.
TOKEN_STORED = "stored"
# The proxy's port for a remote MCP server's calls that get a token of `auth`
# (an entry's `auth:`; sandbox_proxy.API_LISTEN).
API_PORT = 3131
# How the token is sent (basic: "user:token"; bearer: the token alone), and
# the methods the proxy passes: those of MCP's HTTP transports.
API_SEND = ("basic", "bearer")
MCP_METHODS = ("GET", "POST", "DELETE")
# security.api_tokens: what an entry holds, the methods the proxy may pass
# with a token (never TRACE, which echoes the request back), the variables
# that get the placeholder when `env` isn't given, and that placeholder.
TOOL_KEYS = ("auth", "send", "header", "methods", "paths", "env")
TOOL_SEND = ("bearer", "basic")
TOOL_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
GITHUB_API = "api.github.com"
TOOL_ENV = {GITHUB_API: ("GH_TOKEN",)}
TOOL_PLACEHOLDER = "agbox-placeholder-the-proxy-adds-the-token"
# Headers the token can't go in: the proxy sets or drops them, or they say
# where a request goes or how long it is.
TOOL_HEADERS_REFUSED = (
    "connection",
    "content-length",
    "cookie",
    "expect",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
)
# security.inject: what a rule holds, and a secret's name in a value of it: the
# whole value, or in a header what follows a fixed text ("Bearer {name}").
INJECT_KEYS = ("url", "headers", "fields", "query", "methods")
INJECT_VALUE = re.compile(r"\{([A-Za-z0-9_-]+)\}")
INJECT_HEADER = re.compile(r"([ -z|~]*)\{([A-Za-z0-9_-]+)\}")
# The `auth` entry passwords are made from, where a field takes "{created}".
INJECT_MASTER = "master"
# security.limits: what an entry holds, the methods without `methods`, and an
# exception ("POST /login"; `*` and `**` stand for parts of a path, and what
# follows `~` is a regular expression).
LIMIT_KEYS = ("methods", "paths", "allow")
LIMIT_METHODS = ("GET", "HEAD")
# An address of a mailbox, in security.inject and security.limits, where a
# rule's fields are its login's, and a limit's paths are folders.
MAIL_SCHEME = "imaps://"
MAIL_FIELDS = ("user", "password")
LIMIT_ALLOWED = re.compile(r"([A-Z]+) (~?/[!-~]*)")
LIMIT_PATH = re.compile(r"~?/[!-~]*")
# The sandbox's variable with a secret's placeholder; a prefix of its own, so
# that no `auth` name makes one of agbox's variables.
INJECT_VARIABLE = "AGBOX_SECRET_"
# `kind:` of an `auth` entry: a bare 2FA secret (an otpauth:// link is told by
# itself).
KIND_TOTP = "totp"
# What makes tools trust the certificate the proxy shows for those hosts
# (assets/certificate.sh): the system's bundle, with it added, for those that
# don't read it by themselves, and the certificate alone for Node.
TOOL_CA_FILE = "/usr/local/share/ca-certificates/agbox-sandbox.crt"
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
TOOL_CA_ENV = {
    "NODE_EXTRA_CA_CERTS": TOOL_CA_FILE,
    "REQUESTS_CA_BUNDLE": CA_BUNDLE,
    "SSL_CERT_FILE": CA_BUNDLE,
}
# security.mcp_log: how much of the agent's calls to remote MCP servers the
# proxy logs (sandbox_mcplog.SHORT and FULL).
MCP_LOG_OFF = "off"
MCP_LOG_LEVELS = (MCP_LOG_OFF, "short", "full")
# The server's host name: lower case, at least two labels.
API_HOST = re.compile(
    r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+"
)
# Where a token of the global settings' `auth` is stored (auth_token_name).
GLOBAL_SCOPE = "global"

# How apps that work over SSH (Claude's and Codex's desktop apps) reach a folder's
# sandbox, set with `agbox enable ssh` and kept on this machine, never in the
# folder: the app's own login goes into the sandbox, or a gateway on this
# machine swaps it for the agent's placeholder first.
SSH_APP_LOGIN = "app-login"
SSH_GATEWAY = "gateway"
SSH_MODES = (SSH_APP_LOGIN, SSH_GATEWAY)

TEMPLATE = """\
# agbox: what the agent's sandbox gets. The agent works in a clone of this
# folder's git repository, its own, in a Docker volume: your commits go in at
# each start and while a session runs, its commits come out as agbox/<branch>
# branches (`agbox git` goes through them), or through its pushes. Nothing
# else it writes reaches this folder.
{local_note}# Every change to these files is shown to you before the next start.

agent:
  # The coding agents this folder may run (supported: claude, codex); the
  # first one starts with `agbox` alone, any of them with `agbox agent NAME`.
  use: {agents}

  # Settings the agent must run with, in its own format (for Claude, Claude
  # Code's settings.json; for Codex, its config.toml's keys). They win over
  # the folder's own, the agent can't change them, and a change applies at the
  # next start. E.g.:
  #   settings:
  #     claude:
  #       model: opus
  #       permissions:
  #         deny: ["Bash(git push:*)"]   # never push
  settings:{agent_settings}

  # MCP servers, per agent, as the entries of a .mcp.json (for Codex too).
  # Once an agent is listed here these are its only servers: the folder's own
  # (.mcp.json, .codex/config.toml) and those the agent adds are ignored,
  # and the agent can't change them (for Codex, a server of the same name in
  # .codex/config.toml can add keys); a change applies at the next start.
  # `claude: {{}}`: no servers at all. A remote server needs `type: http` or
  # (Claude alone) `sse`; an unknown key is refused, and values are texts.
  # agbox.local.yaml can add your own, or switch one off with `NAME: null`.
  # The agent can read every entry, headers and env too: put no secret in
  # one. A remote server's domain must be on the outbound list. E.g.:
  #   mcp:
  #     claude:
  #       docs: {{type: http, url: "https://docs.example.com/mcp"}}
  #       browser: {{command: npx, args: ["@playwright/mcp@latest"]}}
  mcp:{agent_mcp}

  # Environment variables for the agent (texts: quote a number), set in its
  # managed settings: the agent, what it runs and `sandbox.setup` get them,
  # the sandbox's own set-up and proxy don't. The agent reads them: put no
  # secret in one. Names agbox sets or that steer the proxy, git, credentials
  # or how programs load code (AGBOX_*, *_PROXY, ANTHROPIC_*, CLAUDE_*,
  # CODEX_*, GIT_*, SSH_*, LD_*, PYTHON*, OPENSSL_*, NODE_OPTIONS, PATH, HOME, ...)
  # are refused.
  # agbox.local.yaml can add yours, or change one by its name. E.g.:
  #   env:
  #     APP_ENV: testing
  env:{agent_env}

  # At the first start the agent checks the sandbox has what this project
  # needs and proposes what to add (tools, setup, image, services, domains): agbox
  # shows it when the session ends and applies it only if you agree. After
  # a change here it checks what the change affects. `/agbox-setup` in the
  # agent (`$agbox-setup` in Codex) proposes a fix whenever something is missing.
  self_analysis: {self_analysis}

  # At a start, at most once a day, look for a newer version of the agent's
  # CLI and rebuild the image with it. false: keep the version the image
  # has; `agbox upgrade` gets the latest when you want it.
  upgrade: {upgrade}

sandbox:
  # Base image. Empty: a small Debian image with the agent's CLI. Or:
  #   image: python:3.12-slim          an image by name (Debian/Ubuntu or Alpine)
  #   image: ./docker/dev/Dockerfile   your own Dockerfile
  #   image: service:app               what a service of your compose file uses
  image:{image}

  # Shell commands run as root while the image is built. The image is rebuilt
  # by itself when these, `image` or the base image change.
  install:{install}

  # Shell commands that set the project up, for everyone who works on it:
  # dependencies, code generation, a build. They run in the finished sandbox,
  # in the clone, with the agent's rights and limits (no root, the outbound
  # list), before the agent starts: the first time, and again when they or
  # the project's dependency files (package-lock.json, ...) change. Only what
  # they write in the clone stays, best where git ignores it; tools go in
  # `install`. One that fails is shown, and the session starts all the same.
  # E.g.:
  #   setup:
  #     - npm ci
  #     - ./scripts/agbox-setup.sh
  setup:{setup}

  # Values read on this machine at every start, usable in `install` as $NAME;
  # the image is rebuilt when one changes, e.g. to match a tool's version:
  #   host_values:
  #     NODE_VERSION: node --version
  # The commands run in ~/.config/agbox, not here: don't make them read or run
  # files from this folder, which the agent can change.
  host_values:{host_values}

  # This folder's compose services the agent may reach by name (e.g. mysql),
  # over a private network. Each one listed becomes part of what the agent
  # can use: it should hold nothing hidden from the agent.
  services: {services}

  # Files and folders of this folder git doesn't hold (a local config, test
  # data) copied into the clone at each start and with `agbox push`;
  # never a hidden one (`replace` shows a stand-in). `agbox pull` shows what
  # the agent changed in them and asks before storing it here.
  copy:{copy}

  # Folders the sandbox has beside its clone. `at` alone: one of its own,
  # writable, kept on this machine in agbox's data (`agbox folders` says
  # where), for what a tool stores in the project and git ignores; it
  # outlives the clone and never comes into this folder. With `from`: a
  # folder of this one, read-only, at /mnt/NAME; the agent reads all of it,
  # what git ignores too. E.g.:
  #   folders:
  #     - at: .cache
  #     - at: /mnt/reports
  #       from: build/reports
  folders:{folders}

  # Other projects this sandbox holds too, each a clone of its own
  # repository at its own path, with every protection this one gets; their
  # branches come out as described in documentation/projects.md. Their own
  # agbox.yaml, if any, adds its hidden, replace and copy, and the auth and
  # git.access of its remotes; nothing else of it is used. Their compose
  # services the sandbox reaches as NAME-SERVICE, or by the names you give.
  # Beside this folder when it is a repository; inside it (./billing) when
  # it is a folder of repositories, which is then not cloned itself.
  # `agbox add-project PATH` adds one. E.g.:
  #   projects:
  #     - path: ../billing
  #       services: [api, db]        # billing-api, billing-db
  #     - path: ../auth
  #       services: {{web: auth-web}}
  projects:{projects}

security:
  # Where the sandbox may connect on the internet:
  #   strict: only the domains on your outbound list (Claude, git hosts,
  #     package registries to start with), kept on this machine where neither
  #     the agent nor a commit can widen it: `agbox allow DOMAIN`,
  #     `agbox domains`, `agbox blocked`. A listed domain can receive anything
  #     the agent can read; `agbox egress-log` shows how much went where.
  #   open: the whole internet.
  outbound: {outbound}

  # TCP ports of this machine the sandbox may reach, at host.docker.internal
  # (e.g. a database you run here, not in a compose service): those alone.
  # The rest of this machine and the local network stay closed. E.g.:
  #   host_ports: [5432, 6379]
  host_ports: {host_ports}

  # Tokens for command-line tools and scripts that call an API over HTTPS
  # (gh, glab, curl, ...), by the API's host name. Each is one of `auth`: it
  # stays on this machine, and agbox's proxy adds it to the requests for that
  # host, which it opens to do so; the tool holds a placeholder. The agent can
  # do whatever the token allows: give it as little as it needs. Needs
  # `outbound: strict`, and the host on the outbound list. For each host:
  #   auth: the token's name.
  #   send: bearer (the default; the token alone) or basic (user:token); or
  #   header: PRIVATE-TOKEN  the header the token goes in, by itself.
  #   methods: [GET]   only these (all by default).
  #   paths: [/repos/me/app]  adds the token only below these.
  #   env: [GITLAB_TOKEN]  variables that get the placeholder, for a tool
  #        that wants a token to be set (GH_TOKEN for api.github.com).
  # agbox.local.yaml can add yours. E.g.:
  #   api_tokens:
  #     api.github.com: {{auth: github}}
  api_tokens:{api_tokens}

  # Secrets agbox's proxy puts into requests to addresses you name, so that a
  # script (a browser test's login, say) holds placeholders only. Each
  # `{{name}}` is one of `auth`; the sandbox finds its placeholder in
  # AGBOX_SECRET_<NAME>. Needs `outbound: strict`, and the host on the
  # outbound list. For each rule:
  #   url: the one https address, without what follows `?`.
  #   fields: of a form or JSON body (nested keys: user.password), and
  #   query: parameters after `?` (servers often log those); each swapped only
  #        where its whole value is the placeholder, at exactly that address.
  #   headers: set on every request at or below it ("Bearer {{name}}").
  #   methods: [POST]   only these (all by default).
  # A field may take "{{created}}" too, alone or in a list: there the proxy
  # makes a password for any name `auth` doesn't have (agbox:secret:Anna7), the
  # same one each time, from `auth`'s `master` (agbox makes one without it).
  # A 2FA secret (an otpauth:// link; a bare one with `kind: totp` in `auth`)
  # goes in as its current code. The agent can do what the account it logs in
  # to can: use one made for tests. E.g.:
  #   inject:
  #     - url: https://login.example.com/session
  #       fields: {{password: "{{staff-password}}", otp: "{{staff-2fa}}"}}
  # A mailbox is an address too, imaps://HOST (on the outbound list with its
  # port, HOST:993): the login's `password` and `user`, and only for reading:
  #     - url: imaps://imap.example.com
  #       fields: {{password: "{{test-mail}}"}}
  inject:{inject}

  # Sites only some HTTP methods reach, by host name: for a smoke test of a
  # production site, say, which then can't change it. agbox's proxy refuses
  # every other request. Needs `outbound: strict`. For each host:
  #   methods: [GET, HEAD]  (the default).
  #   paths: ["/shop/**"]   only there (the whole site by default).
  #   allow: ["POST /token"]  exceptions, each a method and a path; those of
  #          `inject` rules with `fields` (a login) need none.
  # A path is exact; `*` is one part of it, `**` all below, and after `~` it
  # is a regular expression for the whole path ("~/orders/[0-9]+").
  # For a mailbox of `inject`, `paths` are the only folders it opens, and
  # `methods` [SEARCH, FETCH]: "imaps://imap.example.com": {{paths: [tests]}}
  # Its subdomains are refused unless they have an entry too. E.g.:
  #   limits:
  #     www.example.com: {{methods: [GET, HEAD]}}
  limits:{limits}

  # Log the agent's calls to the remote MCP servers of `agent.mcp` (`type:
  # http`), on this machine, where the agent can't read or change the log;
  # `agbox mcp-log` shows it, and a start says which servers it can't cover:
  #   off: no log.
  #   short: when, which server and tool, whether it worked, how long.
  #   full: the arguments and results too. Values that look like secrets are
  #     masked (names such as password, token or api_key, and known formats),
  #     as well as can be: treat the log as secret.
  mcp_log: {mcp_log}

  # More parameter names whose values `full` masks, besides the built-in
  # ones; anywhere in a name, whatever its case, `_` and `-`. E.g.:
  #   mcp_log_mask: [customer_id, iban]
  mcp_log_mask: {mcp_log_mask}

  # Hidden from the agent: matching files and folders of the clone look
  # empty, and `copy` leaves them out. Without "/" a pattern matches at any
  # depth; with "/" from this folder; a trailing "/" matches folders only.
  # Letter case counts, as on the clone's disk. Only paths are covered: a
  # file ever committed is in the clone's history.
  hidden:
{hidden}

  # Shown to the agent in place of the real file (read-only), e.g. a .env
  # with local values only:
  #   replace:
  #     .env: .env.agbox
  replace:{replace}

{personal}"""

# agbox.yaml's first lines: where your own settings and this machine's go.
# In a folder they are agbox.local.yaml's, kept out of git; your global
# settings hold your own, and agbox.local.yaml next to them this machine's.
SHARED_NOTE = """\
# Shared: commit it. Your own settings (auth, git, your MCP servers and
# variables) and this machine's (the sandbox's memory, folders it may read)
# go in agbox.local.yaml, kept out of git.
"""
GLOBAL_NOTE = """\
# This machine's settings (the sandbox's memory, folders it may read) go in
# agbox.local.yaml next to this file.
"""

PERSONAL = """\
# Tokens the sandbox may use, each under a name of your choice; they stay on
# this machine, and agbox's proxy adds them (the agent never holds one):
#   token: stored  a token in your Keychain (else ~/.config/agbox); agbox asks
#        for it at the first start, or `agbox auth set NAME`.
#   token: "op://vault/item/field"  a token read from 1Password at each
#        start (with `user: NAME` when the field holds the token alone).
# Best: a token for these repositories only. E.g.:
#   auth:
#     deploy:
#       token: stored
auth:{auth}

git:
  # The name and email on the agent's commits. Empty: yours, from git here.
  identity:{identity}
  # Which token each git remote uses, by the remote's name (an added
  # project's as PROJECT:REMOTE); no other remote gets one. Every remote is
  # reached over HTTPS, an SSH one too. Each one's URL is kept when you
  # approve, and a changed one asks again. E.g.:
  #   access:
  #     origin: deploy
  access:{access}

"""

LOCAL_MCP = """\
  # Your own MCP servers, on top of agbox.yaml's agent.mcp: an entry here
  # wins over the one of the same name there, `NAME: null` switches that one
  # off (`claude: {{}}` here takes none away). The agent can read every entry:
  # put no secret in one; a remote server's token goes in `auth`, by name
  # (`auth: NAME`, or `{{name: NAME, send: bearer}}`): agbox's proxy adds it,
  # and the agent never holds it. E.g.:
  #   mcp:
  #     claude:
  #       notes: {{command: my-notes-mcp}}
  #       jira: {{type: http, url: "https://mcp.example.com/mcp", auth: jira}}
{agent_mcp}
"""

LOCAL_ENV = """\
  # Your own environment variables for the agent, on top of agbox.yaml's
  # agent.env (yours win by name); the same names are refused. The agent
  # reads them: put no secret in one. E.g.:
  #   env:
  #     APP_ENV: testing
{agent_env}
"""

LOCAL_MACHINE = """\
sandbox:
  # The sandbox's memory limit, e.g. 16g or 512m. Empty: three quarters of
  # what Docker has.
  memory:{memory}

  # Folders of this machine the agent may read, each mounted read-only at
  # its own path: absolute paths (~ is your home). Refused: links, your home
  # folder itself and anything above it, ~/.ssh, ~/.config, ~/.aws, ~/.gnupg,
  # ~/.docker, ~/.kube, ~/Library, Docker's socket, agbox's own folders,
  # system folders, and a folder the sandbox clones (or one holding it).
  # `hidden` doesn't apply in them. E.g.:
  #   mounts:
  #     - ~/Projects/shared-lib
  mounts:{mounts}

  # When the files in .agbox/shared cross, both ways: `manual` (at a start,
  # with `agbox push` and with `agbox pull`, which asks) or `live` (within
  # seconds while a session runs; the agent's files arrive here without
  # asking, so open them as you would a download).
  shared: {shared}
"""

LOCAL_SECURITY = """\

security:
  # Your own tokens for command-line tools, on top of agbox.yaml's
  # security.api_tokens: a host here wins over the same one there, `HOST:
  # null` switches that one off. E.g.:
  #   api_tokens:
  #     api.github.com: {{auth: github}}
  api_tokens:{api_tokens}
  # Your own rules for security.inject, beside agbox.yaml's. E.g.:
  #   inject:
  #     - url: https://login.example.com/session
  #       fields: {{password: "{{staff-password}}"}}
  inject:{inject}
  # Your own security.limits: a host here wins over the same one in agbox.yaml.
  limits:{limits}
"""

LOCAL_ONLY_HEADER = """\
# agbox: your own additions for this folder, kept out of git. Every change to
# it is shown to you before the next start.
"""

LOCAL_TEMPLATE = """\
# agbox: your own settings for this folder, on top of agbox.yaml (they win
# where both set one). Keep this file out of git. Every change to it is shown
# to you before the next start.

agent:
{mcp}{env}{machine}{security}
{personal}"""


@dataclass(frozen=True)
class Auth:
    """One `auth` entry: where a token comes from, never its secret
    (`token: stored`, or in a password manager)."""

    name: str
    # Where its token is stored (`auth_token_name`): GLOBAL_SCOPE for your
    # global settings' entries, else the folder's id.
    scope: str
    # Relative paths resolve from here (the settings file's folder).
    base: Path
    # `token: "op://…"`: where a password manager (providers.manager_of) holds
    # it, and `user:` with it (a text or another reference), when the field
    # holds the token alone.
    reference: str | None = None
    user: str | None = None
    # An added project's entry is named `PROJECT.NAME` in the main project's
    # settings; its token stays stored under the project's own name for it.
    stored: str | None = None
    # KIND_TOTP: a 2FA secret, which security.inject sends as its code.
    kind: str | None = None

    @property
    def token_name(self) -> str:
        """The name its token is stored under (credentials.store)."""
        return f"auth:{self.scope}:{self.stored or self.name}"

    @property
    def written(self) -> dict[str, Any]:
        """As the settings write it."""
        kind = {"kind": self.kind} if self.kind else {}
        if self.reference is not None:
            user = {"user": self.user} if self.user else {}
            return {"token": self.reference, **user, **kind}
        return {"token": TOKEN_STORED, **kind}


@dataclass(frozen=True)
class ApiAccess:
    """A host that gets a token of `auth` from the proxy, on its API port:
    a remote MCP server's with `auth:`, for these methods only."""

    host: str
    auth: str
    send: str = "basic"
    methods: tuple[str, ...] = MCP_METHODS


@dataclass(frozen=True)
class ToolAccess:
    """A host of security.api_tokens: the proxy opens the sandbox's HTTPS
    connections to it and adds a token of `auth` to their requests."""

    host: str
    auth: str
    send: str = "bearer"
    # The token alone in this header, instead of `send`'s Authorization.
    header: str | None = None
    methods: tuple[str, ...] = TOOL_METHODS
    # Only requests below these get the token; empty: every one.
    paths: tuple[str, ...] = ()
    env: tuple[str, ...] = ()

    def header_line(self, secret: str) -> str:
        """The header the proxy adds, from the stored "user:token"."""
        token = secret.partition(":")[2]
        if self.header is not None:
            return f"{self.header}: {token}"
        if self.send == "basic":
            encoded = base64.b64encode(secret.encode()).decode()
            return f"Authorization: Basic {encoded}"
        return f"Authorization: Bearer {token}"


@dataclass(frozen=True)
class InjectRule:
    """A rule of security.inject: one address, and the `auth` names of the
    secrets the proxy puts into requests to it, by where they go."""

    host: str
    path: str
    methods: tuple[str, ...] = ()  # empty: all
    # Header -> (the text before the secret, its name).
    headers: dict[str, tuple[str, str]] = field(default_factory=dict)
    # Field -> the names it takes, sandbox_inject.CREATED among them where
    # passwords are made.
    fields: dict[str, tuple[str, ...]] = field(default_factory=dict)
    query: dict[str, str] = field(default_factory=dict)
    mail: bool = False  # a mailbox's address (MAIL_SCHEME)

    @property
    def placed(self) -> list[str]:
        """The names as the rule gives them."""
        headers = [name for _, name in self.headers.values()]
        fields = [name for names in self.fields.values() for name in names]
        return [*headers, *fields, *self.query.values()]

    @property
    def creates(self) -> bool:
        return sandbox_inject.CREATED in self.placed

    @property
    def names(self) -> list[str]:
        """The `auth` names it needs: for passwords it makes, the master's."""
        return [
            INJECT_MASTER if name == sandbox_inject.CREATED else name
            for name in self.placed
        ]


@dataclass(frozen=True)
class Limit:
    """A host of security.limits: the methods that reach it, at `paths` alone
    when there are any, and the exceptions, each a method and its path; paths
    as sandbox_inject.Address reads them."""

    methods: tuple[str, ...] = LIMIT_METHODS
    allowed: tuple[tuple[str, str], ...] = ()
    paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class Mailbox:
    """A mailbox of security.inject: the `auth` names its login takes, by
    field, and what security.limits leaves (no folders: every one)."""

    fields: dict[str, str]
    methods: tuple[str, ...] = sandbox_imap.READING
    folders: tuple[str, ...] = ()


def inject_variable(name: str) -> str:
    return INJECT_VARIABLE + name.replace("-", "_").upper()


def inject_placeholder(name: str, totp: bool = False) -> str:
    """What stands for a secret in the sandbox; a 2FA code's is six digits, as
    login pages take nothing else there."""
    return "000000" if totp else sandbox_inject.PLACEHOLDER + name


@dataclass
class Config:
    root: Path
    agents: list[str]
    default_agent: str
    image: str | None = None
    services: list[str] = field(default_factory=list)
    # security.host_ports: the TCP ports of this machine the sandbox reaches
    # (at host.docker.internal), sorted; nothing else of it.
    host_ports: list[int] = field(default_factory=list)
    # security.mcp_log (one of MCP_LOG_LEVELS), and the parameter names masked
    # in it besides the built-in ones.
    mcp_log: str = MCP_LOG_OFF
    mcp_log_mask: list[str] = field(default_factory=list)
    outbound: str = "strict"
    # Credentials by name: the folder's own and your global settings'.
    auth: dict[str, Auth] = field(default_factory=dict)
    git_identity: dict[str, str] = field(default_factory=dict)  # git.identity
    git_access: dict[str, str] = field(default_factory=dict)  # remote -> auth
    # Remote MCP servers' `auth:`, agent -> host -> which token the proxy
    # adds to its requests, and how (see `api`).
    mcp_auth: dict[str, dict[str, ApiAccess]] = field(default_factory=dict)
    # security.api_tokens: agbox.yaml's and agbox.local.yaml's as written
    # (None there switches off a host of agbox.yaml's), and by host what the
    # two come to.
    api_tokens: dict[str, Any] = field(default_factory=dict)
    local_api_tokens: dict[str, Any] = field(default_factory=dict)
    tools: dict[str, ToolAccess] = field(default_factory=dict)
    # security.inject: agbox.yaml's rules and agbox.local.yaml's as written,
    # and both as read.
    inject: list[Any] = field(default_factory=list)
    local_inject: list[Any] = field(default_factory=list)
    injected: tuple[InjectRule, ...] = ()
    mailboxes: dict[str, Mailbox] = field(default_factory=dict)  # by host
    # security.limits: agbox.yaml's and agbox.local.yaml's as written, and by
    # host what the two and security.inject's logins come to.
    limits: dict[str, Any] = field(default_factory=dict)
    local_limits: dict[str, Any] = field(default_factory=dict)
    limited: dict[str, Limit] = field(default_factory=dict)
    hidden: list[str] = field(default_factory=list)
    replace: dict[str, str] = field(default_factory=dict)
    host_values: dict[str, str] = field(default_factory=dict)
    agent_settings: dict[str, dict] = field(default_factory=dict)
    # agent.mcp, agent -> server name -> entry: agbox.yaml's, and
    # agbox.local.yaml's, where None switches off a server of agbox.yaml's.
    agent_mcp: dict[str, dict[str, dict]] = field(default_factory=dict)
    local_mcp: dict[str, dict[str, dict | None]] = field(default_factory=dict)
    # agent.env: agbox.yaml's, and agbox.local.yaml's, which wins by name.
    env: dict[str, str] = field(default_factory=dict)
    local_env: dict[str, str] = field(default_factory=dict)
    # agbox.local.yaml's sandbox.memory (a size, as Docker reads it) and
    # sandbox.mounts (checked absolute paths, read-only at the same path).
    memory: str | None = None
    mounts: list[Path] = field(default_factory=list)
    live: bool = False  # its sandbox.shared is LIVE
    install: list[str] = field(default_factory=list)
    setup: list[str] = field(default_factory=list)  # sandbox.setup, see projectsetup
    copy: list[str] = field(default_factory=list)  # sandbox.copy, relative paths
    # sandbox.folders, the main project's alone.
    extra_folders: list[SandboxFolder] = field(default_factory=list)
    self_analysis: bool = True
    upgrade: bool = True
    # `agbox enable ssh` for this folder (one of SSH_MODES), or None.
    ssh: str | None = None
    # Where agbox.yaml lives when it is not in the folder: your global settings.
    settings: Path | None = None
    # The settings files exactly as they were read, by name (None: no such
    # file). Approval compares and stores these, never a second read, so what
    # runs is what was approved.
    texts: dict[str, str | None] = field(default_factory=dict, repr=False)
    # The files those are (`texts` is keyed by CONFIG_NAME and OVERRIDE_NAME
    # whichever they are): a second instance's own (agbox-dev.yaml) when the
    # folder has them, see `settings_names`.
    settings_name: str = CONFIG_NAME
    local_name: str = OVERRIDE_NAME
    # sandbox.projects: the projects mounted beside this one (see Project).
    projects: list[Project] = field(default_factory=list)
    # The other folders the sandbox mounts with this one (the main project's
    # and every added one's): the agent writes in each, so a link there is
    # as untrusted as one here.
    beside: list[Path] = field(default_factory=list, repr=False)

    @property
    def mounted(self) -> list[Path]:
        """Every folder of the sandbox this one is mounted in: this one first."""
        return [self.root, *self.beside]

    @property
    def config_dir(self) -> Path:
        return self.settings or self.root

    @property
    def cloned(self) -> bool:
        """Whether the sandbox clones this folder: always, but for a folder
        of repositories (one that is not a repository itself and lists
        projects), which holds the settings and is cloned project by project
        (see is_repository)."""
        return not self.projects or is_repository(self.root)

    @property
    def shared(self) -> str:
        """The folder to exchange files in, relative to this one."""
        return PERSONAL_SHARED if self.root == personal_dir() else SHARED

    @property
    def exchanged(self) -> list[str]:
        """What crosses beside commits: sandbox.copy's entries, then the
        shared folder."""
        return [*(e for e in self.copy if e != self.shared), self.shared]

    @property
    def folders(self) -> list[Config]:
        """Every folder the sandbox mounts, each with its own settings: this
        one, then the added projects'."""
        return [self, *(project.config for project in self.projects)]

    @property
    def service_names(self) -> dict[str, tuple[str | None, str]]:
        """Each service's name in the sandbox -> (its project, None for this
        one; its compose service)."""
        names: dict[str, tuple[str | None, str]] = {
            service: (None, service) for service in self.services
        }
        for project in self.projects:
            for service, name in project.services.items():
                names[name] = (project.name, service)
        return names

    def file_name(self, role: str) -> str:
        """The file read as `role` (CONFIG_NAME or OVERRIDE_NAME)."""
        return self.local_name if role == OVERRIDE_NAME else self.settings_name

    @property
    def settings_file(self) -> Path:
        return self.config_dir / self.settings_name

    def mcp_servers(self, agent: str) -> dict[str, dict] | None:
        """The agent's MCP servers, agbox.local.yaml's over agbox.yaml's by
        name; None when neither file lists the agent under agent.mcp."""
        if agent not in self.agent_mcp and agent not in self.local_mcp:
            return None
        merged: dict[str, dict | None] = {
            **self.agent_mcp.get(agent, {}),
            **self.local_mcp.get(agent, {}),
        }
        return {name: entry for name, entry in merged.items() if entry is not None}

    @property
    def environment(self) -> dict[str, str]:
        """agent.env, agbox.local.yaml's over agbox.yaml's by name."""
        return {**self.env, **self.local_env}

    def api(self, agent: str) -> dict[str, ApiAccess]:
        """The hosts the agent's remote MCP servers get a token for, through
        the proxy's API port; no other agent's."""
        return self.mcp_auth.get(agent, {})

    @property
    def tool_environment(self) -> dict[str, str]:
        """What programs need for security.api_tokens and security.inject: the
        placeholders, and the certificates to trust. A 2FA secret told only by
        its value is known at the start (generate.inject_environment)."""
        if not self.tools and not self.site_hosts:
            return {}
        names = [name for tool in self.tools.values() for name in tool.env]
        return {
            **dict.fromkeys(names, TOOL_PLACEHOLDER),
            **{
                inject_variable(name): inject_placeholder(
                    name, self.auth[name].kind == KIND_TOTP
                )
                for name in self.placeholder_names
            },
            **TOOL_CA_ENV,
        }

    @property
    def inject_names(self) -> list[str]:
        """The `auth` names security.inject uses, each once."""
        names = [n for rule in self.injected for n in rule.names]
        names += [n for box in self.mailboxes.values() for n in box.fields.values()]
        return list(dict.fromkeys(names))

    @property
    def placeholder_names(self) -> list[str]:
        """Those with a placeholder in the sandbox: all but the master, which
        goes to no site."""
        return [name for name in self.inject_names if name != INJECT_MASTER]

    @property
    def creates(self) -> bool:
        """Whether security.inject makes passwords somewhere."""
        return any(rule.creates for rule in self.injected)

    @property
    def inject_hosts(self) -> list[str]:
        return list(dict.fromkeys(rule.host for rule in self.injected))

    @property
    def site_hosts(self) -> list[str]:
        """The hosts whose connections the proxy opens for security.inject
        and security.limits."""
        return list(dict.fromkeys([*self.inject_hosts, *self.limited, *self.mailboxes]))

    def only_injected(self, name: str) -> bool:
        """Whether `auth: NAME` is security.inject's alone: then it is a
        password or the like, never "user:token"."""
        return (
            name in self.inject_names
            and name not in self.git_access.values()
            and not any(self.auth_uses(name))
        )

    def auth_uses(self, name: str) -> tuple[list[ApiAccess], list[ToolAccess]]:
        """The remote MCP servers' hosts and those of security.api_tokens
        that get `auth: NAME`."""
        return (
            [a for h in self.mcp_auth.values() for a in h.values() if a.auth == name],
            [t for t in self.tools.values() if t.auth == name],
        )

    @property
    def is_global(self) -> bool:
        return self.settings is not None and self.settings != self.root

    @property
    def state_dir(self) -> Path:
        """Where agbox writes the files it generates for this folder: outside
        it, so the agent can neither change them nor turn them into links."""
        key = hashlib.sha256(str(self.root).encode()).hexdigest()[:16]
        return cache_dir() / "folders" / key

    @property
    def folder_id(self) -> str:
        """The folder's name for Docker: its base name and a short hash of its
        path, so ~/a/app and ~/b/app never share a project, image or network."""
        return _folder_id(self.root)

    @property
    def image_prefix(self) -> str:
        """Global settings: one set of images for every folder that uses them."""
        if self.is_global:
            found = instance()
            return f"{found}-global" if found else "global"
        return self.folder_id

    @property
    def override_file(self) -> Path:
        return self.config_dir / self.local_name


@dataclass
class Project:
    """A project added to the sandbox (`sandbox.projects`): mounted at its own
    path with the main project's protections. Its own settings, when it has
    an agbox.yaml, add what belongs to its folder: `hidden`, `replace`,
    `copy`, and the `auth` and `git.access` its remotes use (merged into the
    main project's as `NAME.ENTRY`, its remotes as `NAME:REMOTE`)."""

    name: str
    # Its folder's settings: its own agbox.yaml's (or none), `hidden` with
    # the main project's patterns too.
    config: Config
    # Compose service of its stack -> the name the sandbox reaches it by.
    services: dict[str, str] = field(default_factory=dict)

    @property
    def root(self) -> Path:
        return self.config.root

    @property
    def written(self) -> dict[str, Any]:
        """As `agbox add-project` writes it."""
        entry: dict[str, Any] = {"path": str(self.root), "name": self.name}
        if self.services:
            default = {s: f"{self.name}-{s}" for s in self.services}
            entry["services"] = (
                list(self.services) if self.services == default else self.services
            )
        return entry


def docker_name(name: str) -> str:
    """`name` as a part of an image, project, network or volume name agbox
    creates: lower case letters and digits joined by single dashes."""
    value = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return value or "project"


def too_broad(folder: Path) -> bool:
    """Whether sandboxing `folder` would hand over far more than a project:
    the root of a disk, your home, or a folder that holds your home."""
    folder = folder.resolve()
    home = Path.home().resolve()
    return folder == Path(folder.anchor) or folder == home or folder in home.parents


def refuse_broad(folder: Path) -> None:
    if too_broad(folder):
        raise ConfigError(
            f"not sandboxing {folder}: it holds too much (your keys, settings, every "
            "project). cd into a project or a working folder first"
        )


INSTANCE_VARIABLE = "AGBOX_INSTANCE"


def instance() -> str | None:
    """Which agbox this is, when not the plain one: a second install (a
    development version as `agbox-dev`: `dev`) keeps its own settings,
    tokens, sandboxes and images, and never touches the plain one's."""
    value = os.environ.get(INSTANCE_VARIABLE, "")
    if not value:
        return None
    if not re.fullmatch(r"[a-z0-9]{1,16}", value):
        raise ConfigError(
            f"{INSTANCE_VARIABLE}={value!r}: use up to 16 lower case letters or digits"
        )
    return value


def app_name() -> str:
    """`agbox`, or `agbox-dev` for the instance `dev`: the name of its
    folders, Keychain entries and Docker names."""
    found = instance()
    return f"agbox-{found}" if found else "agbox"


def instance_name(role: str) -> str | None:
    """This instance's own name for the settings file `role` (CONFIG_NAME or
    OVERRIDE_NAME): `agbox-dev.yaml` for `dev`; None for the plain agbox."""
    own = app_name()
    return None if own == "agbox" else own + role.removeprefix("agbox")


def settings_names(folder: Path) -> tuple[str, str]:
    """The settings files `folder` uses, (settings, local): a second
    instance reads its own (agbox-dev.yaml, agbox-dev.local.yaml) where the
    folder has them, each in place of the plain one, so settings only it
    understands stay away from the plain agbox; the plain agbox never reads
    them."""
    found = []
    for role in (CONFIG_NAME, OVERRIDE_NAME):
        own = instance_name(role)
        found.append(own if own and (folder / own).is_file() else role)
    return found[0], found[1]


def settings_file(folder: Path) -> Path | None:
    """`folder`'s settings file (agbox.yaml, or this instance's own), if it
    has one."""
    path = folder / settings_names(folder)[0]
    return path if path.is_file() else None


def config_home() -> Path:
    return (
        Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / app_name()
    )


def cache_dir() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / app_name()


def data_dir() -> Path:
    return (
        Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
        / app_name()
    )


def ssh_hosts_file() -> Path:
    """The folders SSH apps may reach, by host name: written by `agbox enable
    ssh`, on this machine only."""
    return config_home() / "ssh" / "hosts.json"


def ssh_hosts(strict: bool = False) -> dict[str, dict[str, Any]]:
    """{host name: {"root": folder, "mode": one of SSH_MODES, "docker":
    Docker's folder, "env": {name: value} carried into its connections,
    "asked": whether you chose the mode}}, the
    last three as at its `agbox enable ssh`. A file that
    can't be read as such: no host when reading for a start, an error when
    about to rewrite it (`strict`), so no other folder's entry is lost."""
    path = ssh_hosts_file()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        if strict:
            raise ConfigError(
                f"{path} can't be read ({error}); fix or remove it"
            ) from None
        return {}
    entries = data if isinstance(data, dict) else None
    hosts = {
        name: {
            "root": entry["root"],
            "mode": entry["mode"],
            "docker": entry.get("docker", ""),
            "env": dict(entry.get("env", {})),
            "asked": entry.get("asked", True),
        }
        for name, entry in (entries or {}).items()
        if isinstance(name, str)
        and isinstance(entry, dict)
        and isinstance(entry.get("root"), str)
        and entry.get("mode") in SSH_MODES
        and isinstance(entry.get("docker", ""), str)
        and _variables(entry.get("env", {}))
        and isinstance(entry.get("asked", True), bool)
    }
    if strict and (entries is None or len(hosts) != len(entries)):
        raise ConfigError(f"{path} has entries agbox doesn't know; fix or remove it")
    return hosts


def _variables(value: object) -> bool:
    return isinstance(value, dict) and all(
        isinstance(k, str)
        and re.fullmatch(r"[A-Z_][A-Z0-9_]*", k)
        and isinstance(v, str)
        for k, v in value.items()
    )


def ssh_mode(root: Path) -> str | None:
    """How SSH apps reach this folder's sandbox (`agbox enable ssh`), or None."""
    for entry in ssh_hosts().values():
        if entry["root"] == str(root):
            return str(entry["mode"])
    return None


def global_dir() -> Path:
    """Where `agbox init --global` puts your default sandbox settings."""
    return config_home()


def personal_dir() -> Path:
    """Your personal sandbox's folder (`agbox my`): `~/.agbox/my`; a second
    install has its own (`~/.agbox-dev/my`)."""
    return (Path.home() / f".{app_name()}" / "my").resolve()


def find(start: Path) -> Config:
    """The settings for a sandbox of `start`: the folder's own agbox.yaml (here
    or in a parent), else your global one, with `start` as the folder."""
    start = start.resolve()
    root = _settings_folder(start)
    if root is not None:
        # The folder's own settings, errors and all: a typo in them must not
        # fall back to other settings.
        refuse_broad(root)
        return load(root)
    if settings_file(global_dir()) is None:
        raise ConfigError(
            f"no {CONFIG_NAME} here or in a parent folder, and no global settings; "
            "run `agbox init` (this folder) or `agbox init --global` (everywhere)"
        )
    refuse_broad(start)
    return load(start, settings=global_dir())


def find_root(start: Path) -> Path:
    root = _settings_folder(start.resolve())
    if root is None:
        raise ConfigError(
            f"no {CONFIG_NAME} here or in a parent folder; run `agbox init` first"
        )
    refuse_broad(root)
    return root


def has_settings(start: Path) -> bool:
    """Whether `find` has settings to use for `start`: its own or your global
    ones."""
    return (
        _settings_folder(start.resolve()) is not None
        or settings_file(global_dir()) is not None
    )


def _settings_folder(start: Path) -> Path | None:
    for folder in (start, *start.parents):
        if settings_file(folder) is not None:
            return folder
    return None


class _UniqueKeys(yaml.SafeLoader):
    """YAML that refuses a key given twice in one mapping. Plain YAML keeps
    the last one silently: a second `security:` pasted below the first would
    drop its `hidden` patterns."""


def _mapping(loader: _UniqueKeys, node: yaml.MappingNode) -> dict[Any, Any]:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            continue
        key = loader.construct_object(key_node, deep=True)
        try:
            again = key in seen
            seen.add(key)
        except TypeError:
            continue
        if again:
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"`{key}` is given twice: merge them into one",
                key_node.start_mark,
            )
    return loader.construct_mapping(node, deep=True)


_UniqueKeys.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def parse(text: str) -> Any:
    """agbox.yaml's text as data; a key given twice is an error."""
    return yaml.load(text, Loader=_UniqueKeys)  # noqa: S506 (a SafeLoader)


class _ComposeKeys(_UniqueKeys):
    """agbox.local.yaml read to find a `compose:` (gone): compose's tags
    (`!reset`, `!override`) load as the plain value they tag, so the message
    can say what of it maps to today's settings."""


def _tagged(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)  # type: ignore[arg-type]


_ComposeKeys.add_multi_constructor("!", _tagged)


def own_settings(text: str | None, path: Path) -> dict[str, Any]:
    """agbox.local.yaml's own settings (OWN), flattened as agbox.yaml's are;
    anything else is refused, `compose:` with what to write instead."""
    if text is None:
        return {}
    _refuse_compose(text, path)
    try:
        data = parse(text) or {}
    except yaml.YAMLError as error:
        raise ConfigError(f"{path}: {error}") from None
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a mapping of settings")
    unknown = sorted(str(k) for k in set(data) - set(KEYS))
    if unknown:
        raise ConfigError(f"{path}: unknown setting(s): {', '.join(unknown)}")
    flat = flatten(data, path)
    shared = sorted(
        k for k in flat if k not in OWN and k not in GONE and flat[k] is not None
    )
    if shared:
        raise ConfigError(
            f"{path}: {', '.join(shared)} belong(s) in {CONFIG_NAME}, shared with "
            f"everyone here; {OVERRIDE_NAME} holds only your own settings and "
            f"this machine's ({', '.join(OWN)})"
        )
    return flat


def _refuse_compose(text: str, path: Path) -> None:
    """A `compose:` (or compose's keys at the top, from before it): gone,
    refused with what of it maps to today's settings."""
    try:
        _, notes = migrate_local(text)
    except yaml.YAMLError:
        return  # not YAML: parse() says so
    if notes:
        raise ConfigError(
            f"{path}: `{COMPOSE_KEY}:` is gone: agbox writes the sandbox's "
            "Docker Compose itself, from named settings. What maps: environment "
            "-> agent.env, mem_limit -> sandbox.memory, read-only bind volumes "
            "(the same path inside) -> sandbox.mounts; anything else is no "
            "longer supported. Yours:\n  "
            + "\n  ".join(notes)
            + "\n`agbox init` (change some settings, or start over) rewrites the "
            "file with what maps, or edit it yourself"
        )


# What a migrated agbox.local.yaml's sizes and names look like.
MEMORY = re.compile(r"([1-9][0-9]*)([mg])", re.IGNORECASE)
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def migrate_local(text: str | None) -> tuple[str | None, list[str]]:
    """agbox.local.yaml without its `compose:` (gone): what maps moved to
    agent.env, sandbox.memory and sandbox.mounts (each as they are checked:
    what wouldn't pass is left out), as YAML, and a line per part saying
    where it went or that it is left out. The text as it was, and no lines,
    when it has no `compose:`. Raises yaml.YAMLError for text that isn't
    YAML."""
    data = yaml.load(text or "", Loader=_ComposeKeys) or {}  # noqa: S506 (a SafeLoader)
    if not isinstance(data, dict):
        return text, []
    old = [k for k in data if k in COMPOSE_TOP or str(k).startswith("x-")]
    if COMPOSE_KEY in data:
        compose = data.pop(COMPOSE_KEY)
    elif old:
        compose = {k: data.pop(k) for k in old}
    else:
        return text, []
    notes: list[str] = []
    env: dict[str, str] = {}
    memory: str | None = None
    mounts: list[str] = []
    compose = compose if isinstance(compose, dict) else {}
    services = compose.get("services")
    for key in compose:
        if key != "services":
            notes.append(f"{key}: left out (no longer supported)")
    for service, spec in (services if isinstance(services, dict) else {}).items():
        for key, value in (spec if isinstance(spec, dict) else {}).items():
            where = f"services.{service}.{key}"
            if key == "environment":
                notes += _migrated_env(value, where, env)
            elif key == "mem_limit" and MEMORY.fullmatch(str(value)):
                memory = str(value).lower()
                notes.append(f"{where}: {value} -> sandbox.memory")
            elif key == "volumes" and isinstance(value, list):
                notes += _migrated_volumes(value, where, mounts)
            else:
                notes.append(f"{where}: left out (no longer supported)")
    if not notes:
        notes.append(f"{COMPOSE_KEY}: empty, left out")
    agent: dict[str, Any] = data["agent"] if isinstance(data.get("agent"), dict) else {}
    sandbox: dict[str, Any] = (
        data["sandbox"] if isinstance(data.get("sandbox"), dict) else {}
    )
    if env:
        agent["env"] = {**env, **(agent.get("env") or {})}
        data["agent"] = agent
    if memory and not sandbox.get("memory"):
        sandbox["memory"] = memory
    if mounts:
        sandbox["mounts"] = [*(sandbox.get("mounts") or []), *mounts]
    if sandbox:
        data["sandbox"] = sandbox
    migrated = yaml.safe_dump(data, sort_keys=False, allow_unicode=True) if data else ""
    return migrated, notes


def _migrated_env(value: Any, where: str, env: dict[str, str]) -> list[str]:
    pairs: list[tuple[str, Any]] = []
    if isinstance(value, dict):
        pairs = [(str(k), v) for k, v in value.items()]
    elif isinstance(value, list):
        for item in value:
            name, has, given = str(item).partition("=")
            pairs.append((name, given if has else None))
    notes = []
    for name, given in pairs:
        if given is None or isinstance(given, (dict, list)):
            notes.append(f"{where}.{name}: left out (no value of its own)")
        elif env_refused(name) is not None:
            notes.append(f"{where}.{name}: left out ({env_refused(name)})")
        else:
            env[name] = str(given).lower() if isinstance(given, bool) else str(given)
            notes.append(f"{where}.{name} -> agent.env")
    return notes


def _migrated_volumes(value: list[Any], where: str, mounts: list[str]) -> list[str]:
    notes = []
    for volume in value:
        source, target, read_only = None, None, False
        if isinstance(volume, dict):
            if volume.get("type", "bind") == "bind":
                source, target = volume.get("source"), volume.get("target")
                read_only = volume.get("read_only") is True
        elif isinstance(volume, str):
            parts = volume.split(":")
            if len(parts) == 3:  # noqa: PLR2004
                source, target = parts[0], parts[1]
                read_only = "ro" in parts[2].split(",")
        shown = f"{where}: {volume if isinstance(volume, str) else source}"
        if not (read_only and source and source == target):
            notes.append(
                f"{shown}: left out (only a read-only bind mount at its own path maps)"
            )
            continue
        problem = mount_refused(str(source))
        if problem is not None:
            notes.append(f"{shown}: left out ({problem})")
        else:
            mounts.append(str(source))
            notes.append(f"{shown} -> sandbox.mounts")
    return notes


def load(
    root: Path,
    settings: Path | None = None,
    text: str | None = None,
    added: bool = False,
    local_text: str | None = None,
) -> Config:
    """The settings of `root` (`settings`: the folder agbox.yaml is in, when
    it is not `root`); `text`: agbox.yaml's text to check instead of the
    file's, as an edit would leave it; `local_text`: agbox.local.yaml's
    likewise (`agbox init` with a file it migrates, see migrate_local)."""
    where = settings or root
    settings_name, local_name = settings_names(where)
    path = where / settings_name
    if (where / "agbox.override.yaml").exists():
        raise ConfigError(
            f"agbox.override.yaml is now called {OVERRIDE_NAME}; rename it"
        )
    try:
        if text is None:
            text = path.read_text(encoding="utf-8")
        data = parse(text) or {}
        override = where / local_name
        override_text = local_text
        if override_text is None and override.is_file():
            override_text = override.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise ConfigError(f"{path}: {error}") from None
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a mapping of settings")
    for old, hint in RENAMED.items():
        if old in data:
            raise ConfigError(f"{path}: {hint}")
    moved = [key for key in data if key in MOVED]
    if moved:
        raise ConfigError(f"{path}: {_moved_hint(moved, data)}")
    unknown = sorted(set(data) - set(KEYS))
    if unknown:
        raise ConfigError(f"{path}: unknown setting(s): {', '.join(unknown)}")
    data = flatten(data, path)
    machine = [key for key in MACHINE if data.get(key) is not None]
    if machine:
        raise ConfigError(
            f"{path}: {', '.join(machine)} belong(s) in {OVERRIDE_NAME}: they are "
            "this machine's (its memory, its folders), not everyone's"
        )

    agents = _str_list(data, "agent.use", path)
    if not agents:
        raise ConfigError(
            f"{path}: no agent configured: write\n  agent:\n    use: [claude]"
        )
    default = agents[0]
    unknown_agents = [name for name in agents if name not in AGENTS]
    if unknown_agents:
        raise ConfigError(
            f"{path}: agent.use: unknown agent(s) {', '.join(unknown_agents)}; "
            f"available: {', '.join(AGENTS)}"
        )
    if settings is not None and settings != root:
        if data.get("sandbox.services"):
            raise ConfigError(
                f"{path}: `sandbox.services` is for a folder's own agbox.yaml, not "
                "the global one"
            )
        if str(data.get("sandbox.image") or "").startswith("service:"):
            raise ConfigError(
                f"{path}: `sandbox.image: service:…` is for a folder's own "
                "agbox.yaml, not the global one"
            )
    is_global = settings is not None and settings != root
    scope = GLOBAL_SCOPE if is_global else _folder_id(root)
    # agbox.local.yaml's own settings win over agbox.yaml's, one by one.
    local_path = where / local_name
    local = own_settings(override_text, local_path)
    auth = {
        **_auth(data, path, scope, where),
        **_auth(local, local_path, scope, where),
    }
    if not is_global:
        # Your global settings' credentials, under the folder's own.
        auth = {**_global_auth(), **auth}
    git, local_git = _git(data, path), _git(local, local_path)
    access = {
        **_access(git, path, auth),
        **_access(local_git, local_path, auth),
    }
    agent_mcp = _agent_mcp(data, path, local=False)
    local_mcp_ = _agent_mcp(local, local_path, local=True)
    api_tokens = _api_tokens(data, path, local=False)
    local_api_tokens = _api_tokens(local, local_path, local=True)
    inject = _inject(data, path)
    local_inject = _inject(local, local_path)
    if INJECT_MASTER in inject_auth_names(inject, local_inject):
        # Without one of yours agbox makes one (cli.sandbox) and keeps it here.
        auth = {INJECT_MASTER: Auth(INJECT_MASTER, scope, where), **auth}
    injected = _injected(((inject, path), (local_inject, local_path)), auth)
    limits, local_limits = _limits(data, path), _limits(local, local_path)
    mailboxes = _mailboxes({**limits, **local_limits}, injected, path)
    injected = tuple(rule for rule in injected if not rule.mail)
    identity = {
        **_git_identity(git, path),
        **_git_identity(local_git, local_path),
    }
    for gone_data, gone_path in ((data, path), (local, local_path)):
        _login_gone(gone_data, gone_path)
        _workspace_gone(gone_data, gone_path)
        _network_gone(gone_data, gone_path)
        _host_access_gone(gone_data, gone_path)
    hidden = _str_list(data, "security.hidden", path)
    services = _str_list(data, "sandbox.services", path)
    # An added project's own `projects:` is never followed: only the main
    # project's list counts, so two projects that add each other just work.
    projects = [] if added else _projects(data, path, root, is_global, hidden, services)
    for project in projects:
        auth, access = _merge_project(project, auth, access, path)
    config = Config(
        settings=settings,
        root=root,
        agents=agents,
        default_agent=default,
        image=_opt_str(data, "sandbox.image", path),
        services=services,
        host_ports=_host_ports(data, path),
        mcp_log=_mcp_log(data, path),
        mcp_log_mask=_mcp_log_mask(data, path),
        outbound=_choice(data, "security.outbound", ("strict", "open"), path),
        auth=auth,
        git_identity=identity,
        git_access=access,
        mcp_auth=_mcp_auth(((agent_mcp, path), (local_mcp_, local_path)), auth),
        api_tokens=api_tokens,
        local_api_tokens=local_api_tokens,
        tools=_tools(((api_tokens, path), (local_api_tokens, local_path)), auth),
        inject=inject,
        local_inject=local_inject,
        injected=injected,
        mailboxes=mailboxes,
        limits=limits,
        local_limits=local_limits,
        limited=_limited({**limits, **local_limits}, injected),
        hidden=hidden,
        replace=_str_map(data, "security.replace", path),
        host_values=_host_values(data, path),
        agent_settings=_agent_settings(data, path),
        agent_mcp=agent_mcp,
        local_mcp=local_mcp_,
        env=_env(data, path),
        local_env=_env(local, local_path),
        memory=_memory(local, local_path),
        mounts=_mounts(local, local_path),
        live=_live(local, local_path),
        install=_str_list(data, "sandbox.install", path),
        setup=_str_list(data, "sandbox.setup", path),
        copy=_copy(data, path),
        extra_folders=(
            []
            if added
            else parse_folders(data.get("sandbox.folders"), f"{path}: sandbox.folders")
        ),
        self_analysis=_bool(data, "agent.self_analysis", path, default=True),
        upgrade=_bool(data, "agent.upgrade", path, default=True),
        ssh=ssh_mode(root),
        texts={CONFIG_NAME: text, OVERRIDE_NAME: override_text},
        settings_name=settings_name,
        local_name=local_name,
        projects=projects,
    )
    if config.environment:
        _env_agents(config, path)
    if config.tools or config.site_hosts:
        _tool_conflicts(config, path)
    if not config.cloned:
        _folder_of_repositories(config, path)
    mounted = [folder.root for folder in config.folders]
    for folder in config.folders:
        folder.beside = [other for other in mounted if other != folder.root]
    _check_mounts(config, local_path)
    _check_shared(config, local_path)
    _check_folders(config, path)
    return config


def _check_folders(config: Config, path: Path) -> None:
    """sandbox.folders against the other settings."""
    where = f"{path}: sandbox.folders"
    if not config.extra_folders:
        return
    if not config.cloned:
        raise ConfigError(
            f"{where}: a folder of repositories has no clone to put them in"
        )
    taken = [(entry, "sandbox.copy") for entry in config.copy]
    taken += [
        (str(PurePosixPath(target)), "security.replace") for target in config.replace
    ]
    taken.append((config.shared, "the shared folder"))
    check_folders(
        config.extra_folders,
        where,
        taken,
        [*(folder.root for folder in config.folders), *config.mounts],
    )
    for folder in config.extra_folders:
        rel = folder.source or folder.at
        if hidden_match([], config.hidden, [rel])[1]:
            raise ConfigError(
                f"{where}: {rel} is hidden from the agent (security.hidden)"
            )


def _check_shared(config: Config, path: Path) -> None:
    """A sandbox.copy entry around the shared folder is asked about, file by
    file: its files can't cross by themselves as well."""
    if not config.live:
        return
    for folder in config.folders:
        around = [str(p) for p in PurePosixPath(folder.shared).parents]
        for entry in folder.copy:
            if entry in around or entry.startswith(f"{folder.shared}/"):
                raise ConfigError(
                    f"{path}: `sandbox.shared: {LIVE}` and `sandbox.copy`'s {entry} "
                    f"both bring in {folder.shared} ({folder.root}): take one out"
                )


PROJECT_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?")
PROJECT_KEYS = ("path", "name", "services")
# A name a service can be reached by: a DNS label.
SERVICE_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def project_name(folder: Path) -> str:
    """The name an added project gets unless `name:` says another: its
    folder's, as a DNS label."""
    value = re.sub(r"[^a-z0-9]+", "-", folder.name.lower()).strip("-")[:32]
    return value.strip("-") or "project"


def _projects(
    data: dict[str, Any],
    path: Path,
    root: Path,
    is_global: bool,
    hidden: list[str],
    services: list[str],
) -> list[Project]:
    """sandbox.projects: each added project, its own settings read, every
    name in the sandbox checked against the others."""
    value = data.get("sandbox.projects")
    if value is None or value == []:
        return []
    where = f"{path}: sandbox.projects"
    if is_global:
        raise ConfigError(
            f"{where} is for a folder's own agbox.yaml, not the global one"
        )
    if not isinstance(value, list):
        raise ConfigError(f"{where} must be a list of projects (`- path: ../other`)")
    found: list[Project] = []
    roots = [root.resolve()]
    # DNS names compare case-insensitively.
    taken = {name.lower(): "this project's" for name in services}
    for number, item in enumerate(value, 1):
        at = f"{where}[{number}]"
        entry = {"path": item} if isinstance(item, str) else item
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise ConfigError(f"{at}: a path, or a mapping with `path:`")
        unknown = sorted(str(k) for k in set(entry) - set(PROJECT_KEYS))
        if unknown:
            raise ConfigError(
                f"{at}: unknown setting(s) {', '.join(unknown)}; "
                f"it holds {', '.join(PROJECT_KEYS)}"
            )
        folder = project_folder(entry["path"], root, at)
        main = roots[0]
        if main in folder.parents and not is_repository(main):
            # A folder of repositories: nothing of it is cloned, so a
            # repository inside it is a project like any other; but not one
            # its `hidden` covers.
            rel = folder.relative_to(main).as_posix()
            if hidden_match([], hidden, [rel])[1]:
                raise ConfigError(
                    f"{at}: {rel} is hidden from the agent (security.hidden); a "
                    "hidden folder can't be a project"
                )
            others = roots[1:]
        elif main in folder.parents:
            raise ConfigError(
                f"{at}: {folder} is inside this project's repository; a project "
                "is added beside it, or in a folder of repositories that is not "
                "one itself"
            )
        else:
            others = roots
        for other in others:
            if folder == other or other in folder.parents or folder in other.parents:
                raise ConfigError(
                    f"{at}: {folder} is, holds or is inside "
                    f"{'this project' if other == main else other}; a project "
                    "is added once, beside the others"
                )
        roots.append(folder)
        name = entry.get("name") or project_name(folder)
        if not isinstance(name, str) or not PROJECT_NAME.fullmatch(name):
            raise ConfigError(
                f"{at}: name {name!r}: lower-case letters, digits and dashes (up to 32)"
            )
        if any(project.name == name for project in found):
            raise ConfigError(
                f"{at}: another project is named `{name}`; give one `name:`"
            )
        mapping = _project_services(entry.get("services"), name, at)
        for service, shown_as in mapping.items():
            if shown_as.lower() in taken:
                raise ConfigError(
                    f"{at}: services: `{shown_as}` ({name}'s `{service}`) is also "
                    f"{taken[shown_as.lower()]}; two services of one name would each "
                    f"answer it, at random: give one another name "
                    f"(`services: {{{service}: {name}-{service}}}`)"
                )
            taken[shown_as.lower()] = f"{name}'s `{service}`"
        found.append(Project(name, project_settings(folder, hidden), mapping))
    return found


def is_repository(folder: Path) -> bool:
    """Whether `folder` is a repository of its own: it has a `.git` (a
    folder, or a file as a worktree's; a link counts too, and is refused
    when it is cloned). The one test of whether the main folder is cloned
    (Config.cloned) and of what `agbox init` finds."""
    return os.path.lexists(folder / ".git")


def _folder_of_repositories(config: Config, path: Path) -> None:
    """A folder of repositories holds no clone: what would go into one is
    refused rather than left out. Its `hidden` patterns apply in every
    project, matched from each project's folder and from this one."""
    if config.copy:
        raise ConfigError(
            f"{path}: `sandbox.copy` copies into this folder's clone, and a folder "
            "of repositories has none: name the files in each project's own "
            f"{CONFIG_NAME}"
        )
    if config.replace:
        raise ConfigError(
            f"{path}: `security.replace` shows stand-ins in this folder's clone, "
            "and a folder of repositories has none: give it in each project's "
            f"own {CONFIG_NAME}"
        )


def project_folder(text: str, root: Path, at: str) -> Path:
    """An added project's folder, from `path:` as written (relative to the
    main project), checked and resolved."""
    folder = Path(text).expanduser()
    if not folder.is_absolute():
        folder = root / folder
    folder = Path(os.path.normpath(folder))
    if not folder.is_dir():
        raise ConfigError(f"{at}: {folder} is not a folder")
    # Mounted where it really is: a link of yours could be repointed.
    folder = folder.resolve()
    if too_broad(folder):
        raise ConfigError(
            f"{at}: {folder} is far more than a project (a disk, your home)"
        )
    return folder


def _project_services(value: Any, name: str, at: str) -> dict[str, str]:
    """`services:`, a list (each as NAME-SERVICE) or a mapping of service to
    the name the sandbox reaches it by."""
    if value is None:
        return {}
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        mapping = {service: f"{name}-{service}" for service in value}
    elif isinstance(value, dict) and all(
        isinstance(k, str) and isinstance(v, str) for k, v in value.items()
    ):
        mapping = dict(value)
    else:
        raise ConfigError(
            f"{at}: services: a list of its compose services, or a mapping of "
            "each to the name the sandbox reaches it by"
        )
    for service, shown_as in mapping.items():
        if not SERVICE_NAME.fullmatch(shown_as):
            raise ConfigError(
                f"{at}: services: `{service}` as {shown_as!r}: a name of letters, "
                "digits and dashes"
            )
    return mapping


def project_settings(folder: Path, hidden: list[str]) -> Config:
    """An added project's own settings, when it has them, with the main
    project's `hidden` patterns before its own: the project gets every
    protection the main one has, and what its own settings add."""
    settings_name, _ = settings_names(folder)
    if (folder / settings_name).is_file():
        try:
            config = load(folder, added=True)
        except ConfigError as error:
            raise ConfigError(f"added project {folder}: {error}") from None
    else:
        config = Config(root=folder, agents=[], default_agent="", texts={})
        config.texts = {CONFIG_NAME: None, OVERRIDE_NAME: None}
    config.hidden = [*hidden, *(p for p in config.hidden if p not in hidden)]
    config.services = []
    config.projects = []
    return config


def _merge_project(
    project: Project, auth: dict[str, Auth], access: dict[str, str], path: Path
) -> tuple[dict[str, Auth], dict[str, str]]:
    """The main project's `auth` and `git.access` with the project's own
    added: its entries as `NAME.ENTRY` (stored under their own names), its
    remotes as `NAME:REMOTE`; the main project's own `NAME:REMOTE` wins."""
    own = project.config
    renamed = {entry_name: f"{project.name}.{entry_name}" for entry_name in own.auth}
    merged_auth = dict(auth)
    for entry_name, entry in own.auth.items():
        merged_auth[renamed[entry_name]] = dataclasses.replace(
            entry, name=renamed[entry_name], stored=entry.stored or entry.name
        )
    merged_access = dict(access)
    for key, entry_name in own.git_access.items():
        target = f"{project.name}:{key}"
        if target not in merged_access:
            merged_access[target] = renamed[entry_name]
    return merged_auth, merged_access


DEFAULT_HIDDEN = [".env", "*.key", "id_rsa", "id_ed25519", "secrets/"]


def render(
    agents: list[str],
    image: str | None = None,
    services: list[str] | None = None,
    hidden: list[str] | None = None,
    git_identity: dict[str, str] | None = None,
    outbound: str = "strict",
    auth: dict[str, dict[str, Any]] | None = None,
    access: dict[str, str] | None = None,
    install: list[str] | None = None,
    setup: list[str] | None = None,
    host_values: dict[str, str] | None = None,
    replace: dict[str, str] | None = None,
    agent_settings: dict[str, Any] | None = None,
    agent_mcp: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
    host_ports: list[int] | None = None,
    mcp_log: str = MCP_LOG_OFF,
    mcp_log_mask: list[str] | None = None,
    api_tokens: dict[str, Any] | None = None,
    inject: list[Any] | None = None,
    limits: dict[str, Any] | None = None,
    self_analysis: bool = True,
    upgrade: bool = True,
    copy: list[str] | None = None,
    folders: list[dict[str, str]] | None = None,
    projects: list[Any] | None = None,
    shared: bool = False,
) -> str:
    """agbox.yaml with these values and all the explaining comments. shared:
    a folder's, without your own settings (auth, git), which
    render_local writes to agbox.local.yaml."""
    hidden = DEFAULT_HIDDEN if hidden is None else hidden
    return (
        TEMPLATE.format(
            local_note=SHARED_NOTE if shared else GLOBAL_NOTE,
            agents="[" + ", ".join(agents) + "]",
            agent_settings=_block(agent_settings or {}, 4, "{}"),
            agent_mcp=_block(agent_mcp or {}, 4, "{}"),
            agent_env=_block(env or {}, 4, "{}"),
            self_analysis="true" if self_analysis else "false",
            upgrade="true" if upgrade else "false",
            image=f" {scalar(image)}" if image else "",
            install=_block(install or [], 4, "[]"),
            setup=_block(setup or [], 4, "[]"),
            host_values=_block(host_values or {}, 4, "{}"),
            services="[" + ", ".join(scalar(s) for s in services or []) + "]",
            copy=_block(copy or [], 4, "[]"),
            folders=_block(folders or [], 4, "[]"),
            projects=_block(projects or [], 4, "[]"),
            hidden="\n".join(f"    - {scalar(p)}" for p in hidden)
            if hidden
            else "    []",
            outbound=outbound,
            host_ports="[" + ", ".join(str(p) for p in host_ports or []) + "]",
            api_tokens=_block(api_tokens or {}, 4, "{}"),
            inject=_block(inject or [], 4, "[]"),
            limits=_block(limits or {}, 4, "{}"),
            mcp_log=mcp_log,
            mcp_log_mask="[" + ", ".join(scalar(n) for n in mcp_log_mask or []) + "]",
            replace=_block(replace or {}, 4, "{}"),
            personal="" if shared else _personal(git_identity, auth, access),
        )
        .replace("hidden:\n    []", "hidden: []")
        .rstrip("\n")
        + "\n"
    )


def render_local(
    auth: dict[str, dict[str, Any]] | None = None,
    access: dict[str, str] | None = None,
    git_identity: dict[str, str] | None = None,
    local_mcp: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
    memory: str | None = None,
    mounts: list[str] | None = None,
    shared: str | None = None,
    api_tokens: dict[str, Any] | None = None,
    inject: list[Any] | None = None,
    limits: dict[str, Any] | None = None,
    own: bool = True,
) -> str:
    """agbox.local.yaml with your own settings, this machine's and the
    explaining comments. own=False: your MCP servers, variables and tools'
    tokens and this machine's settings alone (your other own settings are in
    agbox.yaml)."""
    mcp = LOCAL_MCP.format(
        agent_mcp=f"  mcp:{_block(local_mcp, 4, '{}')}\n" if local_mcp else ""
    )
    variables = LOCAL_ENV.format(
        agent_env=f"  env:{_block(env, 4, '{}')}\n" if env else ""
    )
    machine = LOCAL_MACHINE.format(
        memory=f" {scalar(memory)}" if memory else "",
        mounts=_block(mounts or [], 4, "[]"),
        shared=shared or MANUAL,
    )
    security = LOCAL_SECURITY.format(
        api_tokens=_block(api_tokens or {}, 4, "{}"),
        inject=_block(inject or [], 4, "[]"),
        limits=_block(limits or {}, 4, "{}"),
    )
    if not own:
        return f"{LOCAL_ONLY_HEADER}\nagent:\n{mcp}{variables}{machine}{security}"
    text = LOCAL_TEMPLATE.format(
        mcp=mcp,
        env=variables,
        machine=machine,
        security=security,
        personal=_personal(git_identity, auth, access),
    )
    return text.rstrip("\n") + "\n"


def has_own(text: str | None) -> bool:
    """Whether agbox.yaml's text sets any of your own settings: a
    credential, a commit identity or a remote's credential."""
    data = parse(text or "")
    if not isinstance(data, dict):
        return False
    git: dict[str, Any] = data["git"] if isinstance(data.get("git"), dict) else {}
    return bool(data.get("auth") or git.get("identity") or git.get("access"))


def _personal(
    git_identity: dict[str, str] | None,
    auth: dict[str, dict[str, Any]] | None,
    access: dict[str, str] | None,
) -> str:
    identity = "".join(
        f"\n    {k}: {scalar(v)}" for k, v in (git_identity or {}).items() if v
    )
    access_text = "".join(
        f"\n    {scalar(k)}: {scalar(v)}" for k, v in (access or {}).items()
    )
    return PERSONAL.format(
        auth=_block(auth or {}, 2, "{}"),
        identity=identity,
        access=access_text or " {}",
    )


def _block(value: Any, indent: int, empty: str) -> str:
    """A value as the YAML that follows its key: ` []`/` {}` when empty, else
    a block on the next lines, `indent` spaces in."""
    if not value:
        return f" {empty}"
    text = yaml.safe_dump(
        value, default_flow_style=False, sort_keys=False, allow_unicode=True
    )
    return "".join(f"\n{' ' * indent}{line}" for line in text.splitlines())


def scalar(value: str) -> str:
    """A YAML scalar, quoted only when it has to be."""
    try:
        plain = yaml.safe_load(value) == value
    except yaml.YAMLError:
        plain = False
    return value if plain and value[:1] not in "*&!|>%@`" else json.dumps(value)


def create(root: Path, agents: str | Sequence[str], **values: Any) -> str:
    """Write agbox.yaml; agents is a name or a list (the first is the default).
    Returns the text written."""
    # Shared (your own settings left to agbox.local.yaml) unless given some.
    own = ("auth", "access", "git_identity")
    values.setdefault("shared", not any(values.get(k) for k in own))
    text = render([agents] if isinstance(agents, str) else list(agents), **values)
    write_in_folder(root / CONFIG_NAME, text)
    return text


def refuse_link(path: Path) -> None:
    """Stop before agbox reads or writes a file of the folder that is a
    symbolic link (one the agent could have made, pointing anywhere)."""
    if path.is_symlink():
        raise ConfigError(
            f"{path} is a symbolic link; agbox doesn't write through links in "
            "the folder: remove it (or replace it with the file) and try again"
        )


def write_in_folder(path: Path, text: str, append: bool = False) -> None:
    """Write (or append to) a file of the project folder from this machine,
    never through a link: refused when the file is one, dangling or not, and
    opened with O_NOFOLLOW, so one made in between fails too."""
    refuse_link(path)
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    flags |= os.O_APPEND if append else os.O_TRUNC
    try:
        descriptor = os.open(path, flags, 0o644)
    except OSError as error:
        if error.errno == errno.ELOOP:
            refuse_link(path)  # made in between
            raise ConfigError(f"{path} is a symbolic link; remove it") from None
        raise
    with os.fdopen(descriptor, "a" if append else "w", encoding="utf-8") as handle:
        handle.write(text)


def _agent_use(text: str) -> re.Match[str] | None:
    """The `use: [..]` line of the top-level `agent:` block, never one nested
    deeper (such as under `agent.settings`); group 2 is inside the brackets."""
    block = re.search(r"^agent:[ \t]*(?:#.*)?$((?:\n(?:[ \t]+.*|[ \t]*))*)", text, re.M)
    if not block:
        return None
    body = block.group(1)
    indent = re.search(r"^([ \t]+)[^\s#]", body, re.M)
    if not indent:
        return None
    line = re.compile(
        rf"^({re.escape(indent.group(1))}use:[ \t]*\[)(.*)\][ \t]*(?:#.*)?$", re.M
    )
    return line.search(text, block.start(1), block.end(1))


def add_agent(root: Path, agent: str) -> bool:
    """Add an agent to an existing config (to `agent.use`), keeping its
    comments. False if it is there already."""
    path = root / settings_names(root)[0]
    refuse_link(path)
    config = load(root)
    if agent in config.agents:
        return False
    text = path.read_text(encoding="utf-8")
    match = _agent_use(text)
    if not match:
        raise ConfigError(f"{path}: add `{agent}` to `agent.use` by hand")
    names = [n.strip() for n in match.group(2).split(",") if n.strip()]
    text = text[: match.start(2)] + ", ".join(names + [agent]) + text[match.end(2) :]
    write_in_folder(path, text)
    return True


def _opt_str(data: dict[str, Any], key: str, path: Path) -> str | None:
    value = data.get(key)
    if value is None or value == "":
        return None
    if not isinstance(value, (str, int, float)):
        raise ConfigError(f"{path}: `{key}` must be a single value")
    return str(value)


def replacements(config: Config) -> dict[Path, Path]:
    """`replace` as absolute paths: target in the folder -> source on the host."""
    result = {}
    for target, source in config.replace.items():
        target_path = Path(os.path.normpath(config.root / target))
        if target_path != config.root and config.root not in target_path.parents:
            raise ConfigError(f"replace: `{target}` is outside this folder")
        source_path = Path(source).expanduser()
        if not source_path.is_absolute():
            source_path = config.config_dir / source_path
        if not source_path.exists():
            raise ConfigError(f"replace: `{source}` (for `{target}`) does not exist")
        result[target_path] = checked_source(
            source_path, config.mounted, f"replace: `{source}`"
        )
    return result


def checked_source(path: Path, roots: Path | Iterable[Path], what: str) -> Path:
    """A host path to mount, refused when it lies in a folder the sandbox
    mounts (where the agent can write: `config.mounted`) and reaches elsewhere
    through a link: the agent could otherwise point it at any file on this
    machine before the next start."""
    absolute = Path(os.path.normpath(path))
    real_roots = [r.resolve() for r in ([roots] if isinstance(roots, Path) else roots)]
    # The first part of the path that leads into a folder, however it is
    # spelled (/tmp for /private/tmp, a link of yours to the folder): from
    # there on, every part must be what it seems.
    parts = absolute.parts
    for count in range(1, len(parts) + 1):
        real = Path(*parts[:count]).resolve()
        if any(real == root or root in real.parents for root in real_roots):
            expected = real.joinpath(*parts[count:])
            break
    else:
        return absolute.resolve()  # outside the folders: the agent cannot change it
    if absolute.resolve() != expected:
        raise ConfigError(
            f"{what} is a symbolic link, or inside one, in a folder the sandbox "
            "mounts; agbox does "
            "not follow links the agent could have changed: replace it with the "
            "real file"
        )
    return expected


def read_host_values(config: Config) -> dict[str, str]:
    """Run the `host_values` commands here on the host; one line of output each."""
    import subprocess

    values = {}
    for name, command in config.host_values.items():
        try:
            # Not in the folder: the agent could plant files there that the
            # command would read or run.
            home = config_home()
            home.mkdir(parents=True, exist_ok=True)
            result = subprocess.run(
                ["sh", "-c", command],
                cwd=home,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            raise ConfigError(
                f"sandbox.host_values: `{name}` took longer than 30s"
            ) from None
        value = result.stdout.strip()
        if result.returncode != 0 or not value:
            detail = result.stderr.strip() or "no output"
            raise ConfigError(f"sandbox.host_values: `{name}` failed ({detail})")
        if "\n" in value:
            raise ConfigError(
                f"sandbox.host_values: `{name}` printed more than one line"
            )
        values[name] = value
    return values


def _host_values(data: dict[str, Any], path: Path) -> dict[str, str]:
    values = _str_map(data, "sandbox.host_values", path)
    for name in values:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise ConfigError(
                f"{path}: sandbox.host_values: `{name}` is not a valid variable name"
            )
    return values


# agent.env names refused (compared in upper case): agbox's own and what it
# sets in the sandbox; what steers the proxy, git, ssh or the agent's
# credentials; and what changes how programs load their code or settings
# (shells, the dynamic loader, OpenSSL, iptables, Node, Perl, Ruby). agent.env
# only reaches the agent's process through its managed settings, never root's
# set-up or the proxy; this list is a second layer.
ENV_REFUSED_PREFIXES = (
    "AGBOX",
    "ANTHROPIC_",
    "CLAUDE_",
    "CODEX_",
    "GIT_",
    "SSH_",
    "LD_",
    "PYTHON",
    "XDG_",
    "SSL_",
    "XTABLES_",
    "IPTABLES_",
    "OPENSSL_",
    "PERL5",
    "RUBY",
    "GEM_",
    "BASH_FUNC_",
)
ENV_REFUSED = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "FTP_PROXY",
    "PATH",
    "HOME",
    "USER",
    "SHELL",
    "ENV",
    "BASH_ENV",
    "BASHOPTS",
    "SHELLOPTS",
    "PS4",
    "IFS",
    "GCONV_PATH",
    "LOCPATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "TERM",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "COLORTERM",
    "LC_TERMINAL",
    "LC_TERMINAL_VERSION",
)


def env_refused(name: str) -> str | None:
    """Why agent.env can't set `name`; None when it can."""
    if not ENV_NAME.fullmatch(name):
        return "not a variable name: letters, digits and _, not first a digit"
    upper = name.upper()
    agbox_sets = {
        variable.upper()
        for agent in AGENTS.values()
        for variable in [
            *agent.env,
            *(
                name
                for name in (
                    [agent.credential.base_url_variable]
                    + [kind.variable for kind in agent.credential.kinds]
                    if agent.credential
                    else []
                )
                if name
            ),
        ]
    }
    if (
        upper in ENV_REFUSED
        or upper in agbox_sets
        or upper.startswith(ENV_REFUSED_PREFIXES)
    ):
        return (
            "agbox sets it, or it steers the proxy, git, ssh, the agent's "
            "login or how the sandbox is set up"
        )
    return None


def _env(data: dict[str, Any], path: Path) -> dict[str, str]:
    """agent.env: name -> text, each name one agent.env may set."""
    value = data.get("agent.env")
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{path}: `agent.env` must map variable names to texts")
    env: dict[str, str] = {}
    for name, given in value.items():
        if not isinstance(name, str):
            raise ConfigError(f"{path}: agent.env: {name!r} is not a variable name")
        problem = env_refused(name)
        if problem is not None:
            raise ConfigError(f"{path}: agent.env: `{name}` is refused: {problem}")
        if not isinstance(given, str) or "\0" in given:
            raise ConfigError(
                f"{path}: agent.env: `{name}` must be a text (quote a number, "
                "true or a date)"
            )
        env[name] = given
    return env


def _env_agents(config: Config, path: Path) -> None:
    """agent.env reaches only the agent's process, through its managed
    settings' environment: refused for an agent that has none."""
    lacking = [
        name
        for name in config.agents
        if not (AGENTS[name].settings_env and AGENTS[name].managed_settings)
    ]
    if lacking:
        raise ConfigError(
            f"{path}: agent.env can't reach {', '.join(lacking)}: agbox gives "
            "variables only through an agent's managed settings, which it has "
            "none of; remove agent.env or that agent from agent.use"
        )


def _live(data: dict[str, Any], path: Path) -> bool:
    """sandbox.shared: whether the shared folder's files cross by themselves."""
    value = data.get("sandbox.shared")
    if value not in (None, MANUAL, LIVE):
        raise ConfigError(f"{path}: `sandbox.shared` must be {MANUAL} or {LIVE}")
    return value == LIVE


def _memory(data: dict[str, Any], path: Path) -> str | None:
    """sandbox.memory: a size Docker reads (16g, 512m), lower case."""
    value = data.get("sandbox.memory")
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not MEMORY.fullmatch(value):
        raise ConfigError(
            f"{path}: `sandbox.memory` must be a size in megabytes or gigabytes, "
            "such as 512m or 16g"
        )
    return value.lower()


# sandbox.mounts: below your home, these (and what is inside them) are
# refused: keys, credentials, Docker's and agbox's state, macOS's own.
HOME_REFUSED = (
    ".ssh",
    ".config",
    ".aws",
    ".gnupg",
    ".docker",
    ".kube",
    "Library",
    ".colima",
    ".orbstack",
    ".rd",
    ".lima",
    ".local/share/containers",
)
# And these system folders, with what is inside them (Docker's socket
# among them: /var/run, /run).
SYSTEM_REFUSED = (
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/private",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/tmp",
    "/usr",
    "/var",
    "/System",
    "/Library",
    "/cores",
)
# Paths the sandbox's own image and mounts use (generate.HOME,
# generate.SKILLS_TARGET): a mount holding one would cover it.
SANDBOX_PATHS = ("/home/agent", "/opt/agbox")


def mount_refused(text: str, folders: Iterable[Path] = ()) -> str | None:
    """Why sandbox.mounts can't hold `text`; None when it can. `folders`:
    the folders the sandbox clones (and a folder of repositories), which a
    mount may neither be in nor hold."""
    path = Path(text).expanduser()
    if not path.is_absolute():
        return "not an absolute path (~ is your home)"
    if any(part in (".", "..") for part in PurePosixPath(text).parts):
        return "a path with . or .. in it; write it plainly"
    path = Path(os.path.normpath(path))
    for at in (path, *path.parents):
        if at.is_symlink():
            return f"{at} is a link; name the folder it points to"
    if not path.exists():
        return "no such file or folder"
    if path.is_socket() or path.name.casefold().endswith(_SOCKETS):
        return "a socket: control of a program on this machine"
    home = Path.home()

    def holds(outer: Path, inner: Path) -> bool:
        # Real paths, letter case ignored: on a disk that ignores case
        # (macOS's, as a rule) ~/.SSH is ~/.ssh and /USERS/me your home; on
        # one that doesn't this refuses a little more.
        outer_key, inner_key = _mount_key(outer), _mount_key(inner)
        return outer_key == inner_key or outer_key in inner_key.parents

    if holds(path, home):
        return "your home folder, or a folder holding it: too much in there"
    for name in HOME_REFUSED:
        if holds(home / name, path):
            return f"inside ~/{name}, which holds keys, credentials or settings"
    for system in SYSTEM_REFUSED:
        if holds(Path(system), path):
            return f"inside {system}, a folder of the system"
    if path == Path("/"):
        return "the whole disk"
    own = [config_home(), cache_dir(), data_dir()]
    docker_host = os.environ.get("DOCKER_HOST", "")
    if docker_host.startswith("unix://"):
        own.append(Path(docker_host[len("unix://") :]))
    for folder in own:
        if holds(path, folder) or holds(folder, path):
            return f"holds or is inside {folder}, agbox's or Docker's own"
    for target in SANDBOX_PATHS:
        if holds(path, Path(target)) or holds(Path(target), path):
            return f"holds or is inside {target}, which the sandbox uses itself"
    for folder in folders:
        if holds(path, folder) or holds(folder, path):
            return (
                f"holds or is inside {folder}, a folder the sandbox clones: "
                "add a repository with `sandbox.projects`"
            )
    return None


_SOCKETS = ("docker.sock", "containerd.sock", "podman.sock", "crio.sock")


def _mount_key(path: Path) -> PurePosixPath:
    """How mount_refused compares paths: resolved, then case-folded."""
    return PurePosixPath(os.path.realpath(path).casefold())


def _mounts(data: dict[str, Any], path: Path) -> list[Path]:
    """sandbox.mounts, each checked (but against the folders the sandbox
    clones: _check_mounts), expanded, once."""
    found: list[Path] = []
    for entry in _str_list(data, "sandbox.mounts", path):
        problem = mount_refused(entry)
        if problem is not None:
            raise ConfigError(f"{path}: sandbox.mounts: {entry}: {problem}")
        mount = Path(os.path.normpath(Path(entry).expanduser()))
        if mount not in found:
            found.append(mount)
    return found


def _check_mounts(config: Config, path: Path) -> None:
    """Refuse a mount in or holding a folder the sandbox clones."""
    folders = [folder.root for folder in config.folders]
    for mount in config.mounts:
        problem = mount_refused(str(mount), folders)
        if problem is not None:
            raise ConfigError(f"{path}: sandbox.mounts: {mount}: {problem}")


def _agent_settings(data: dict[str, Any], path: Path) -> dict[str, dict]:
    from .agents import AGENTS

    value = data.get("agent.settings")
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(
        isinstance(v, dict) for v in value.values()
    ):
        raise ConfigError(
            f"{path}: `agent.settings` must map agent names to their settings"
        )
    unknown = sorted(set(value) - set(AGENTS))
    if unknown:
        raise ConfigError(
            f"{path}: agent.settings: unknown agent(s): {', '.join(unknown)}"
        )
    return value


def _agent_mcp(data: dict[str, Any], path: Path, local: bool) -> dict[str, Any]:
    """agent.mcp: agent -> server name -> its entry, as the agent reads it;
    local: agbox.local.yaml's, where an entry may be null (switched off)."""
    value = data.get("agent.mcp")
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{path}: `agent.mcp` must map agent names to their servers")
    servers: dict[str, Any] = {}
    for agent, entries in value.items():
        where = f"{path}: agent.mcp.{agent}"
        if agent not in AGENTS:
            raise ConfigError(
                f"{path}: agent.mcp: unknown agent {agent}; available: "
                f"{', '.join(AGENTS)}"
            )
        if AGENTS[agent].managed_mcp is None:
            raise ConfigError(f"{where}: agbox can't set {agent}'s MCP servers")
        # A bare `claude:` would take every server away: say so with `{}`.
        if not isinstance(entries, dict):
            raise ConfigError(
                f"{where} must map server names to their entries ({{}}: no servers)"
            )
        for name, entry in entries.items():
            if not isinstance(name, str) or not MCP_NAME.fullmatch(name):
                raise ConfigError(
                    f"{where}: server name {name!r} must be letters, digits, "
                    "`-` and `_` (the agent builds its tool names from it)"
                )
            if entry is None and local:
                continue
            _mcp_entry(entry, f"{where}.{name}", local, AGENTS[agent].mcp_types)
        servers[agent] = entries
    return servers


# The keys of an entry, for every agent those of a .mcp.json (Claude's format):
# a server started in the sandbox, or a remote one.
MCP_LOCAL_KEYS = {"type", "command", "args", "env"}
MCP_REMOTE_KEYS = {"type", "url", "headers", "headersHelper", "auth"}
MCP_NAME = re.compile(r"[A-Za-z0-9_-]+")


def _mcp_entry(entry: Any, where: str, local: bool, types: tuple[str, ...]) -> None:
    """Refuse an MCP server entry the agent wouldn't read as written; what
    passes is plain JSON. types: the remote servers the agent can reach."""
    if not isinstance(entry, dict) or not (
        _text(entry.get("command")) or _text(entry.get("url"))
    ):
        raise ConfigError(
            f"{where} must be a mapping with a `command` (a server started in "
            f"the sandbox) or a `url` and a `type` ({' or '.join(types)}, "
            "a remote one)" + (", or null to switch it off" if local else "")
        )
    remote = "url" in entry
    keys = MCP_REMOTE_KEYS if remote else MCP_LOCAL_KEYS
    unknown = sorted(str(key) for key in set(entry) - keys)
    if unknown:
        raise ConfigError(
            f"{where}: unknown key(s) {', '.join(unknown)}; a "
            f"{'remote' if remote else 'started'} server takes "
            f"{', '.join(sorted(keys))}"
        )
    if remote and entry.get("type") not in types:
        raise ConfigError(
            f"{where}.type must be {' or '.join(types)} for a server with a `url`"
            + (" (this agent knows no other)" if len(types) == 1 else "")
        )
    if not remote and entry.get("type", "stdio") != "stdio":
        raise ConfigError(f"{where}.type must be stdio for a server with a `command`")
    for key in ("command", "url", "headersHelper"):
        if key in entry and not _text(entry[key]):
            raise ConfigError(f"{where}.{key} must be a text")
    args = entry.get("args", [])
    if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
        raise ConfigError(f"{where}.args must be a list of texts")
    for key in ("env", "headers"):
        value = entry.get(key, {})
        if not isinstance(value, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in value.items()
        ):
            raise ConfigError(
                f"{where}.{key} must map names to texts (quote numbers and dates)"
            )
    if "auth" in entry:
        _mcp_auth_entry(entry, where)


def _mcp_auth_entry(entry: dict[str, Any], where: str) -> None:
    """A remote server's `auth:`: `NAME` or `{name: NAME, send: basic|bearer}`,
    on an https URL the proxy can stand in for, with no other credential."""
    value = entry["auth"]
    name, send = _mcp_auth_value(value)
    if name is None or not AUTH_NAME.fullmatch(name):
        raise ConfigError(
            f"{where}.auth: an `auth` name, or `{{name: NAME, send: basic|bearer}}`"
        )
    if send not in API_SEND:
        raise ConfigError(
            f"{where}.auth.send: `basic` (the stored user:token) or `bearer` "
            "(the token alone)"
        )
    if entry.get("type") != "http":
        raise ConfigError(
            f"{where}.auth: only a `type: http` server takes `auth` (an sse "
            "server's message endpoint can't be sent through the proxy)"
        )
    if mcp_token_host(entry["url"]) is None:
        raise ConfigError(
            f"{where}.url: with `auth`, an https URL on a host name without a "
            "port or user (https://mcp.example.com/mcp)"
        )
    if "headersHelper" in entry or any(
        k.lower() == "authorization" for k in entry.get("headers", {})
    ):
        raise ConfigError(
            f"{where}: `auth` sets the Authorization header; leave out "
            "headersHelper and an Authorization header"
        )


def _mcp_auth_value(value: Any) -> tuple[str | None, Any]:
    """An `auth:` value's name and how it is sent (unchecked)."""
    if isinstance(value, str):
        return value, "basic"
    if isinstance(value, dict) and not set(value) - {"name", "send"}:
        name = value.get("name")
        return (name if isinstance(name, str) else None), value.get("send", "basic")
    return None, None


def mcp_auth_names(*servers: dict[str, Any] | None) -> set[str]:
    """The `auth` names MCP entries (agent -> name -> entry) use."""
    return {
        name
        for each in servers
        for entries in (each or {}).values()
        for entry in entries.values()
        if isinstance(entry, dict) and "auth" in entry
        for name in [_mcp_auth_value(entry["auth"])[0]]
        if name is not None
    }


def mcp_token_host(url: str) -> str | None:
    """The host of an https URL the proxy can stand in for, else None."""
    try:
        parts = urlsplit(url)
        parts.port  # noqa: B018 (raises on a malformed port)
    except ValueError:
        return None
    if (
        parts.scheme != "https"
        or parts.username is not None
        or parts.password is not None
        or parts.netloc != parts.hostname
        or not API_HOST.fullmatch(parts.netloc)
    ):
        return None
    return parts.netloc


def mcp_proxied(entry: dict[str, Any], logged_as: str | None = None) -> dict[str, Any]:
    """An MCP entry as the agent gets it: with `auth`, its URL through the
    proxy's API port (http://127.0.0.1:PORT/HOST/PATH) and no `auth` key.
    logged_as: the server's name when its calls are logged (mcplog.servers);
    they go to /NAME/PATH there, with `auth` or without."""
    if "auth" not in entry and logged_as is None:
        return entry
    parts = urlsplit(entry["url"])
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    proxied = {k: v for k, v in entry.items() if k != "auth"}
    proxied["url"] = f"http://127.0.0.1:{API_PORT}/{logged_as or parts.netloc}{target}"
    return proxied


def _mcp_auth(
    files: tuple[tuple[dict[str, Any], Path], ...],
    auth: dict[str, Auth],
) -> dict[str, dict[str, ApiAccess]]:
    """Per agent, the hosts its remote MCP servers' `auth:` gives a token, of
    the servers it gets (agbox.local.yaml's over agbox.yaml's, so one
    switched off or replaced asks for nothing): each name must be a stored
    token, and a host gets one token, sent one way."""
    found: dict[str, dict[str, ApiAccess]] = {}
    for agent in dict.fromkeys(a for servers, _ in files for a in servers):
        merged: dict[str, tuple[Any, Path]] = {}
        for servers, path in files:
            merged.update((k, (v, path)) for k, v in servers.get(agent, {}).items())
        hosts: dict[str, ApiAccess] = {}
        for server, (entry, path) in merged.items():
            if entry is None or "auth" not in entry:
                continue
            where = f"{path}: agent.mcp.{agent}.{server}.auth"
            name, send = _mcp_auth_value(entry["auth"])
            host = mcp_token_host(entry["url"])
            assert name is not None and host is not None
            if name not in auth:
                raise ConfigError(
                    f"{where}: uses `{name}`, which `auth` doesn't name "
                    f"({', '.join(auth) or 'none'})"
                )
            access = ApiAccess(host, name, send)
            if hosts.setdefault(host, access) != access:
                raise ConfigError(
                    f"{where}: {host} already gets `{hosts[host].auth}` "
                    f"({hosts[host].send}) from another server; a host gets one "
                    "token, sent one way"
                )
        if hosts:
            found[agent] = hosts
    return found


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _api_tokens(data: dict[str, Any], path: Path, local: bool) -> dict[str, Any]:
    """security.api_tokens as written, each entry checked; in agbox.local.yaml
    (`local`) None switches off a host of agbox.yaml's."""
    value = data.get("security.api_tokens")
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(
            f"{path}: `security.api_tokens` must map host names to entries, e.g. "
            "{api.github.com: {auth: github}}"
        )
    for host, entry in value.items():
        where = f"{path}: security.api_tokens: `{host}`"
        _tool_host(host, where)
        if entry is not None or not local:
            _tool(host, entry, where)
    return value


def _tool_host(host: Any, where: str) -> None:
    """One host name exactly: no pattern, address, port or path."""
    if (
        not isinstance(host, str)
        or not API_HOST.fullmatch(host)
        or host.rpartition(".")[2].isdigit()
    ):
        raise ConfigError(
            f"{where}: name one host as the tool calls it, lower case, without "
            "https://, a port, a path or `*` (api.github.com)"
        )


def _tool(host: str, entry: Any, where: str) -> ToolAccess:
    """One entry of security.api_tokens."""
    if not isinstance(entry, dict):
        raise ConfigError(f"{where}: give it a token: `{{auth: NAME}}`")
    unknown = [str(key) for key in entry if key not in TOOL_KEYS]
    if unknown:
        raise ConfigError(
            f"{where}: unknown key(s) {', '.join(unknown)}; it takes "
            f"{', '.join(TOOL_KEYS)}"
        )
    name = entry.get("auth")
    if not isinstance(name, str) or not AUTH_NAME.fullmatch(name):
        raise ConfigError(f"{where}: auth: the name of a token in `auth`")
    send, header = entry.get("send", "bearer"), entry.get("header")
    if send not in TOOL_SEND:
        raise ConfigError(
            f"{where}: send: `bearer` (the token alone) or `basic` (the stored "
            "user:token)"
        )
    if header is not None and (
        "send" in entry
        or not isinstance(header, str)
        or not re.fullmatch(r"[A-Za-z0-9-]+", header)
        or header.lower() in TOOL_HEADERS_REFUSED
    ):
        raise ConfigError(
            f"{where}: header: the name of the header the token goes in by "
            "itself (PRIVATE-TOKEN), instead of `send`"
        )
    methods = _tool_list(entry, "methods", where, TOOL_METHODS)
    if not methods or not set(methods) <= set(TOOL_METHODS):
        raise ConfigError(f"{where}: methods: of {', '.join(TOOL_METHODS)}")
    paths = _tool_list(entry, "paths", where, ())
    if "paths" in entry and not paths:
        raise ConfigError(f"{where}: paths: name one, or leave it out for all")
    for path in paths:
        if not re.fullmatch(r"/[^\s?#\\]*", path) or {".", ".."} & set(
            unquote(path).split("/")
        ):
            raise ConfigError(
                f"{where}: paths: {path!r} is not the start of a URL's path "
                "(/repos/me/app)"
            )
    env = _tool_list(entry, "env", where, TOOL_ENV.get(host, ()))
    for variable in env:
        problem = env_refused(variable)
        if variable in TOOL_CA_ENV:
            problem = "agbox sets it for these hosts' certificate"
        if problem is not None:
            raise ConfigError(f"{where}: env: `{variable}` is refused: {problem}")
    return ToolAccess(
        host,
        name,
        send,
        header,
        methods,
        tuple(path.rstrip("/") for path in paths),
        env,
    )


def _tool_list(
    entry: dict[str, Any], key: str, where: str, default: tuple[str, ...]
) -> tuple[str, ...]:
    value = entry.get(key)
    if key not in entry:
        return default
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}: {key}: a list of texts")
    return tuple(dict.fromkeys(value))


def _tools(
    files: tuple[tuple[dict[str, Any], Path], ...], auth: dict[str, Auth]
) -> dict[str, ToolAccess]:
    """What security.api_tokens comes to, agbox.local.yaml's over agbox.yaml's
    by host (one switched off there asks for nothing)."""
    merged: dict[str, tuple[Any, Path]] = {}
    for entries, path in files:
        merged.update((host, (entry, path)) for host, entry in entries.items())
    found: dict[str, ToolAccess] = {}
    for host, (entry, path) in merged.items():
        if entry is None:
            continue
        where = f"{path}: security.api_tokens: `{host}`"
        tool = _tool(host, entry, where)
        if tool.auth not in auth:
            raise ConfigError(
                f"{where}: uses `{tool.auth}`, which `auth` doesn't name "
                f"({', '.join(auth) or 'none'})"
            )
        found[host] = tool
    return found


def _inject(data: dict[str, Any], path: Path) -> list[Any]:
    """security.inject as written, each rule checked."""
    value = data.get("security.inject")
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(
            f"{path}: `security.inject` must be a list of rules, each with a `url` "
            "and `fields`, `headers` or `query`"
        )
    for number, entry in enumerate(value, 1):
        _inject_rule(entry, f"{path}: security.inject: rule {number}")
    return value


def _inject_rule(entry: Any, where: str) -> InjectRule:
    """One rule of security.inject."""
    if not isinstance(entry, dict):
        raise ConfigError(f"{where}: give it a `url` and `fields`")
    unknown = [str(key) for key in entry if key not in INJECT_KEYS]
    if unknown:
        raise ConfigError(
            f"{where}: unknown key(s) {', '.join(unknown)}; it takes "
            f"{', '.join(INJECT_KEYS)}"
        )
    if str(entry.get("url")).startswith(MAIL_SCHEME):
        return _mail_rule(entry, where)
    host, url_path = _inject_url(entry.get("url"), where)
    methods = _tool_list(entry, "methods", where, ())
    if ("methods" in entry and not methods) or not set(methods) <= set(TOOL_METHODS):
        raise ConfigError(f"{where}: methods: of {', '.join(TOOL_METHODS)}")
    headers: dict[str, tuple[str, str]] = {}
    for header, value in _inject_places(entry, "headers", where).items():
        if (
            not re.fullmatch(r"[A-Za-z0-9-]+", header)
            or header.lower() in TOOL_HEADERS_REFUSED
        ):
            raise ConfigError(f"{where}: headers: `{header}` can't hold a secret")
        found = INJECT_HEADER.fullmatch(value) if isinstance(value, str) else None
        if found is None:
            raise ConfigError(
                f'{where}: headers: {header}: write "{{NAME}}" or "Bearer {{NAME}}", '
                "NAME being one of `auth`, in quotes"
            )
        headers[header] = (found[1], found[2])
    fields = {}
    for name, value in _inject_places(entry, "fields", where).items():
        values = value if isinstance(value, list) else [value]
        fields[name] = tuple(
            dict.fromkeys(_inject_name(v, f"{where}: fields: {name}") for v in values)
        )
        if not values:
            raise ConfigError(f"{where}: fields: {name}: an empty list")
    query = {
        name: _inject_name(value, f"{where}: query: {name}")
        for name, value in _inject_places(entry, "query", where).items()
    }
    rule = InjectRule(host, url_path, methods, headers, fields, query)
    if not rule.names:
        raise ConfigError(f"{where}: say where: `fields`, `headers` or `query`")
    named = [name for _, name in headers.values()] + list(query.values())
    if sandbox_inject.CREATED in named:
        raise ConfigError(f'{where}: "{{created}}" is for `fields` alone')
    if INJECT_MASTER in rule.placed:
        raise ConfigError(
            f"{where}: `{INJECT_MASTER}` is what passwords are made from, and goes "
            'to no site: write "{created}", or name your secret otherwise'
        )
    return rule


def _mail_rule(entry: dict[str, Any], where: str) -> InjectRule:
    """A rule whose address is a mailbox."""
    host = entry["url"][len(MAIL_SCHEME) :].rstrip("/")
    if not API_HOST.fullmatch(host) or host.rpartition(".")[2].isdigit():
        raise ConfigError(
            f"{where}: url: a mailbox is {MAIL_SCHEME}HOST, in lower case, without "
            "a port or a folder (security.limits' `paths` give folders)"
        )
    places = _inject_places(entry, "fields", where)
    if (
        set(entry) != {"url", "fields"}
        or "password" not in places
        or not set(places) <= set(MAIL_FIELDS)
    ):
        raise ConfigError(
            f"{where}: a mailbox takes `fields` alone: `password`, and `user` when "
            "it is a secret too"
        )
    fields: dict[str, tuple[str, ...]] = {
        name: (_inject_name(value, f"{where}: fields: {name}"),)
        for name, value in places.items()
    }
    if {names[0] for names in fields.values()} & {
        sandbox_inject.CREATED,
        INJECT_MASTER,
    }:
        raise ConfigError(f"{where}: a mailbox logs in with a stored secret")
    return InjectRule(host, "", fields=fields, mail=True)


def _inject_name(value: Any, where: str) -> str:
    """The name that a "{NAME}" gives."""
    found = INJECT_VALUE.fullmatch(value) if isinstance(value, str) else None
    if found is None:
        # {name} without quotes is a mapping to YAML: the likely slip.
        raise ConfigError(
            f'{where}: write "{{NAME}}", NAME being one of `auth`, in quotes'
        )
    return found[1]


def _inject_places(entry: dict[str, Any], key: str, where: str) -> dict[str, Any]:
    value = entry.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(
        isinstance(name, str) and name for name in value
    ):
        raise ConfigError(
            f'{where}: {key}: a mapping of names to "{{NAME}}", in quotes'
        )
    return value


def _inject_url(url: Any, where: str) -> tuple[str, str]:
    """A rule's host and path: one https address on the usual port."""
    try:
        parts = urlsplit(url) if isinstance(url, str) else None
    except ValueError:
        parts = None
    if (
        parts is None
        or parts.scheme != "https"
        or not API_HOST.fullmatch(parts.netloc)
        or parts.netloc.rpartition(".")[2].isdigit()
        or "?" in url
        or "#" in url
        or not re.fullmatch(r"(/[!-~]*)?", parts.path)
        or "\\" in parts.path
        or {".", ".."} & set(unquote(parts.path).split("/"))
    ):
        raise ConfigError(
            f"{where}: url: one https address, its host in lower case, without a "
            "port or what follows `?` (https://login.example.com/session)"
        )
    return parts.netloc, parts.path or "/"


def _injected(
    files: tuple[tuple[list[Any], Path], ...], auth: dict[str, Auth]
) -> tuple[InjectRule, ...]:
    """The rules of security.inject, agbox.yaml's then agbox.local.yaml's:
    each secret one of `auth`, and never two for one place."""
    rules: list[InjectRule] = []
    variables: dict[str, str] = {}
    for entries, path in files:
        for number, entry in enumerate(entries, 1):
            where = f"{path}: security.inject: rule {number}"
            rule = _inject_rule(entry, where)
            if rule.creates and sandbox_inject.CREATED in auth:
                raise ConfigError(
                    f'{where}: "{{created}}" makes passwords: give the entry '
                    "`created` of `auth` another name"
                )
            if rule.creates and auth[INJECT_MASTER].kind is not None:
                raise ConfigError(
                    f"{where}: `{INJECT_MASTER}` in `auth` is a long random text, "
                    "without `kind`"
                )
            for name in rule.names:
                if name not in auth:
                    raise ConfigError(
                        f"{where}: uses `{name}`, which `auth` doesn't name "
                        f"({', '.join(auth) or 'none'})"
                    )
                other = variables.setdefault(inject_variable(name), name)
                if other != name and INJECT_MASTER not in (other, name):
                    raise ConfigError(
                        f"{where}: `{name}` and `{other}` would share the variable "
                        f"{inject_variable(name)}: rename one in `auth`"
                    )
            for before in rules:
                taken = _same_places(before, rule)
                if taken:
                    raise ConfigError(
                        f"{where}: {', '.join(taken)}: another rule already fills "
                        f"it at {before.host}{before.path}"
                    )
            rules.append(rule)
    return tuple(rules)


def _limits(data: dict[str, Any], path: Path) -> dict[str, Any]:
    """security.limits as written, each entry checked."""
    value = data.get("security.limits")
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(
            f"{path}: `security.limits` must map host names to entries, e.g. "
            "{www.example.com: {methods: [GET, HEAD]}}"
        )
    for host, entry in value.items():
        where = f"{path}: security.limits: `{host}`"
        if str(host).startswith(MAIL_SCHEME):
            _mail_limit(entry, where)
            continue
        _tool_host(host, where)
        _limit(entry, where)
    return value


def _mail_limit(entry: Any, where: str) -> Limit:
    """One of a mailbox: its `paths` are folders, by their exact names."""
    if not isinstance(entry, dict) or not set(entry) <= {"methods", "paths"}:
        raise ConfigError(f"{where}: a mailbox takes `methods` and `paths` (folders)")
    methods = _tool_list(entry, "methods", where, sandbox_imap.READING)
    if not methods or not set(methods) <= set(sandbox_imap.READING):
        raise ConfigError(
            f"{where}: methods: of {', '.join(sandbox_imap.READING)}: a mailbox is "
            "opened for reading alone"
        )
    paths = _tool_list(entry, "paths", where, ())
    if "paths" in entry and not paths:
        raise ConfigError(f"{where}: paths: at least one folder, or leave it out")
    if any(re.search(r"[*%~]|^$", name) or not name.isprintable() for name in paths):
        raise ConfigError(f"{where}: paths: folders by their exact names")
    return Limit(methods, paths=paths)


def _mailboxes(
    limits: dict[str, Any], rules: tuple[InjectRule, ...], path: Path
) -> dict[str, Mailbox]:
    """The mailboxes of security.inject, each with its limit."""
    found = {}
    for rule in rules:
        if rule.mail:
            where = f"security.limits: `{MAIL_SCHEME}{rule.host}`"
            limit = _mail_limit(limits.get(MAIL_SCHEME + rule.host, {}), where)
            fields = {field: names[0] for field, names in rule.fields.items()}
            found[rule.host] = Mailbox(fields, limit.methods, limit.paths)
    for host in limits:
        if host.startswith(MAIL_SCHEME) and host[len(MAIL_SCHEME) :] not in found:
            raise ConfigError(
                f"{path}: security.limits: `{host}` has no rule in security.inject: "
                "agbox holds a mailbox to a limit only where it logs in"
            )
    return found


def _limit(entry: Any, where: str) -> Limit:
    """One entry of security.limits."""
    if not isinstance(entry, dict):
        raise ConfigError(f"{where}: give it `methods: [GET, HEAD]`")
    unknown = [str(key) for key in entry if key not in LIMIT_KEYS]
    if unknown:
        raise ConfigError(
            f"{where}: unknown key(s) {', '.join(unknown)}; it takes "
            f"{', '.join(LIMIT_KEYS)}"
        )
    methods = _tool_list(entry, "methods", where, LIMIT_METHODS)
    paths = _tool_list(entry, "paths", where, ())
    for text in paths:
        if not LIMIT_PATH.fullmatch(text) or not _is_address(text):
            raise ConfigError(f"{where}: paths: {text!r} is not {LIMIT_ADDRESS}")
    if "paths" in entry and not paths:
        raise ConfigError(f"{where}: paths: at least one, or leave it out")
    if not methods or not set(methods) <= set(TOOL_METHODS):
        raise ConfigError(f"{where}: methods: of {', '.join(TOOL_METHODS)}")
    allowed = []
    for text in _tool_list(entry, "allow", where, ()):
        found = LIMIT_ALLOWED.fullmatch(text)
        if found is None or found[1] not in TOOL_METHODS or not _is_address(found[2]):
            raise ConfigError(
                f'{where}: allow: {text!r} is not a method ("POST /login") and '
                f"{LIMIT_ADDRESS}"
            )
        allowed.append((found[1], found[2]))
    return Limit(methods, tuple(allowed), paths)


LIMIT_ADDRESS = (
    "a path: an exact one without what follows `?`, one with `*` (one part) or "
    "`**` (all below), or after `~` a regular expression (~/orders/[0-9]+)"
)


def _is_address(text: str) -> bool:
    if text[0] != "~" and (
        re.search(r"[?#\\]", text) or {".", ".."} & set(unquote(text).split("/"))
    ):
        return False
    try:
        sandbox_inject.Address(text)
    except (ValueError, re.error):
        return False
    return True


def _limited(limits: dict[str, Any], rules: tuple[InjectRule, ...]) -> dict[str, Limit]:
    """What security.limits comes to: with the addresses security.inject fills
    fields at (a login sends a POST), which were named for it already."""
    found = {}
    for host, entry in limits.items():
        if host.startswith(MAIL_SCHEME):
            continue
        limit = _limit(entry, f"security.limits: `{host}`")
        logins = [
            # `=`: that address, whatever signs it has.
            (method, ("=" if "*" in rule.path else "") + rule.path)
            for rule in rules
            if rule.host == host and rule.fields
            for method in rule.methods or ("POST",)
        ]
        found[host] = Limit(
            limit.methods,
            tuple(dict.fromkeys([*limit.allowed, *logins])),
            limit.paths,
        )
    return found


def _same_places(one: InjectRule, other: InjectRule) -> list[str]:
    """What both rules would fill in one request."""
    if (one.host, one.mail) != (other.host, other.mail):
        return []
    if one.methods and other.methods and not set(one.methods) & set(other.methods):
        return []
    a, b = (unquote(rule.path).rstrip("/") + "/" for rule in (one, other))
    found: list[str] = []
    if a.startswith(b) or b.startswith(a):
        mine = {header.lower() for header in one.headers}
        found += [header for header in other.headers if header.lower() in mine]
    if unquote(one.path) == unquote(other.path):
        found += [name for name in other.fields if name in one.fields]
        found += [name for name in other.query if name in one.query]
    return found


def inject_auth_names(*entries: list[Any] | None) -> set[str]:
    """The `auth` names security.inject's rules use, as written (checked)."""
    return {
        name
        for each in entries
        for entry in each or []
        for name in _inject_rule(entry, "security.inject").names
    }


def used_by(config: Config, host: str) -> str:
    """The setting that has the proxy open a host of config.site_hosts."""
    injected = host in config.inject_hosts or host in config.mailboxes
    return "security.inject" if injected else "security.limits"


def _tool_conflicts(config: Config, path: Path) -> None:
    """What can't go with security.api_tokens and security.inject.

    A remote MCP server's host: its calls get their token on the proxy's API
    port, where they are logged (security.mcp_log); here they would pass by
    the log. Nor the API of an agent of the folder's, which gets the agent's
    own login."""
    used = {
        **dict.fromkeys(config.limited, "security.limits"),
        **dict.fromkeys(config.inject_hosts, "security.inject"),
        **dict.fromkeys(config.tools, "security.api_tokens"),
    }
    for host in config.site_hosts:
        if host in config.tools:
            raise ConfigError(
                f"{path}: {used_by(config, host)}: `{host}` is in "
                "security.api_tokens too: give its token as `headers` "
                "of a security.inject rule instead"
            )
    for host, setting in used.items():
        above = [name for name in config.limited if host.endswith("." + name)]
        if above and host not in config.limited:
            raise ConfigError(
                f"{path}: {setting}: `{host}` is below `{above[0]}`, which "
                "security.limits holds: give it an entry there too (and a token "
                "of security.api_tokens as `headers` of a security.inject rule)"
            )
    for agent in config.agents:
        credential = AGENTS[agent].credential
        for host in sorted(credential.hosts() if credential else ()):
            if host in used:
                raise ConfigError(
                    f"{path}: {used[host]}: `{host}`: the agent's own API; "
                    "its token is `agbox token set`'s"
                )
    for servers in (config.agent_mcp, config.local_mcp):
        for entries in servers.values():
            for name, entry in entries.items():
                url = entry.get("url") if isinstance(entry, dict) else None
                mcp_host = _url_host(url) if isinstance(url, str) else None
                if mcp_host in used:
                    raise ConfigError(
                        f"{path}: {used[mcp_host]}: `{mcp_host}` is the MCP server "
                        f"`{name}`'s host: give the server its token with `auth:` "
                        "in agent.mcp instead"
                    )
    if config.creates and not config.only_injected(INJECT_MASTER):
        raise ConfigError(
            f"{path}: auth: `{INJECT_MASTER}` is what security.inject makes "
            "passwords from: use another entry for anything else"
        )
    clash = sorted(set(config.environment) & set(config.tool_environment))
    if clash:
        raise ConfigError(
            f"{path}: agent.env: {', '.join(clash)}: agbox sets it for "
            "security.api_tokens and security.inject; remove it there, or name "
            "other variables in the host's `env`"
        )


def _url_host(url: str) -> str | None:
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return host.rstrip(".") if host else None


def tool_auth_names(*entries: dict[str, Any] | None) -> set[str]:
    """The `auth` names security.api_tokens' entries (host -> entry) use."""
    return {
        entry["auth"]
        for each in entries
        for entry in (each or {}).values()
        if isinstance(entry, dict) and isinstance(entry.get("auth"), str)
    }


def local_mcp(text: str | None, path: Path) -> dict[str, Any]:
    """agbox.local.yaml's agent.mcp, from its text, for `agbox init` to keep
    when it starts over; what else is wrong in the file doesn't matter here
    (starting over is how it gets fixed), a malformed agent.mcp is refused."""
    mcp = _local_node(text, path, "agent", "mcp")
    return _agent_mcp({"agent.mcp": mcp}, path, local=True)


def local_used_auth(
    text: str | None,
    path: Path,
    mcp: dict[str, Any],
    api_tokens: dict[str, Any] | None = None,
    inject: list[Any] | None = None,
) -> dict:
    """The `auth` entries of agbox.local.yaml's text that its MCP servers
    (`mcp`, as local_mcp read it), `api_tokens` and `inject` (as local_kept did) name,
    as written, for `agbox init` to keep with them; one that isn't a stored
    token is refused (names it lacks are your global settings'). The rest of
    the file isn't read."""
    entries = _local_node(text, path, "auth")
    entries = entries if isinstance(entries, dict) else {}
    kept: dict[str, Any] = {}
    used = mcp_auth_names(mcp) | tool_auth_names(api_tokens)
    for name in sorted(used | inject_auth_names(inject)):
        if name not in entries:
            continue
        entry = entries[name]
        if not isinstance(entry, dict) or "token" not in entry:
            raise ConfigError(
                f"{path}: auth: `{name}`, used by an MCP server, "
                "security.api_tokens or security.inject, must be a token to be kept"
            )
        _token_entry(entry, name, "", path.parent, f"{path}: auth: `{name}`")
        kept[name] = entry
    return kept


def local_kept(text: str | None, path: Path) -> dict[str, Any]:
    """agbox.local.yaml's agent.env, sandbox.memory, sandbox.mounts,
    sandbox.shared, security.api_tokens and security.inject as written
    (render_local's `env`, `memory`, `mounts`, `shared`, `api_tokens`,
    `inject`), for `agbox init` to keep; those it doesn't set are left out."""
    flat = own_settings(text, path)
    kept = {
        "env": flat.get("agent.env"),
        "memory": flat.get("sandbox.memory"),
        "mounts": _str_list(flat, "sandbox.mounts", path),
        # `manual` is what it is anyway: nothing to keep.
        "shared": LIVE if _live(flat, path) else None,
        "api_tokens": _api_tokens(flat, path, local=True),
        "inject": _inject(flat, path),
        "limits": _limits(flat, path),
    }
    return {key: value for key, value in kept.items() if value}


def _local_node(text: str | None, path: Path, *keys: str) -> Any:
    """The value at `keys` in a YAML text, read alone; None without one."""
    try:
        node: yaml.Node | None = yaml.compose(text or "", Loader=yaml.SafeLoader)
        for key in keys:
            node = _child(node, key)
        return (
            None
            if node is None
            else yaml.load(yaml.serialize(node), Loader=_UniqueKeys)  # noqa: S506 (a SafeLoader)
        )
    except yaml.YAMLError as error:
        raise ConfigError(f"{path}: {error}") from None


def _child(node: yaml.Node | None, key: str) -> yaml.Node | None:
    """The value node of `key` in a mapping node; None without one."""
    if not isinstance(node, yaml.MappingNode):
        return None
    for key_node, value in node.value:
        if isinstance(key_node, yaml.ScalarNode) and key_node.value == key:
            return value if isinstance(value, yaml.Node) else None
    return None


def flatten(data: dict[str, Any], path: Path) -> dict[str, Any]:
    """The grouped settings as `group.key` -> value (auth and git as they
    are); a group that isn't a mapping, or holds an unknown key, is refused."""
    flat: dict[str, Any] = {}
    for key, value in data.items():
        if key not in GROUPS:
            flat[key] = value
            continue
        if value is None:
            continue
        if not isinstance(value, dict):
            raise ConfigError(
                f"{path}: `{key}` must be a mapping ({', '.join(_current_keys(key))})"
            )
        unknown = sorted(str(k) for k in set(value) - set(GROUPS[key]))
        if unknown:
            raise ConfigError(
                f"{path}: {key}: unknown setting(s) {', '.join(unknown)}; "
                f"it holds {', '.join(_current_keys(key))}"
            )
        flat.update({f"{key}.{name}": v for name, v in value.items()})
    return flat


def _current_keys(group: str) -> list[str]:
    return [name for name in GROUPS[group] if f"{group}.{name}" not in GONE]


def _moved_hint(moved: list[str], data: dict[str, Any]) -> str:
    """What to write instead of the top-level settings agbox.yaml had before
    its groups (agent, sandbox, security)."""
    lines = []
    if {"agents", "default_agent"} & set(moved):
        agents = data.get("agents")
        names = agents if isinstance(agents, list) else [agents] if agents else []
        default = data.get("default_agent")
        if default in names:
            names = [default] + [n for n in names if n != default]
        use = ", ".join(map(str, names)) or "claude"
        lines.append(
            f"agents/default_agent -> agent.use: [{use}] (the first is the default)"
        )
    lines += [
        f"{key} -> {MOVED[key]}"
        for key in moved
        if key not in ("agents", "default_agent")
    ]
    return (
        "agbox.yaml's settings are grouped now (agent, sandbox, security); "
        "move these:\n  " + "\n  ".join(lines)
    )


# What _unneeded has said already, once per file and key in a run: agbox
# loads the settings more than once.
_UNNEEDED_SAID: set[tuple[Path, str]] = set()


def _unneeded(path: Path, key: str) -> None:
    """A removed setting holding what is now always so: said, not refused."""
    if (path, key) in _UNNEEDED_SAID:
        return
    _UNNEEDED_SAID.add((path, key))
    print(
        f"agbox: {path}: `{key}` is no longer needed; remove the line",
        file=sys.stderr,
    )


def _workspace_gone(data: dict[str, Any], path: Path) -> None:
    """`sandbox.workspace`: the sandbox always works in a clone (what
    `isolated` was); `shared` is refused."""
    if "sandbox.workspace" not in data:
        return
    if data["sandbox.workspace"] == "isolated":
        _unneeded(path, "sandbox.workspace")
        return
    if data["sandbox.workspace"] == "shared":
        raise ConfigError(
            f"{path}: `sandbox.workspace: shared` is gone: the agent always works "
            "in a clone of this folder's git repository, and only commits reach "
            "this folder. Remove the line; the folder must be the top of a git "
            "repository with a commit (`git init` and commit first if it isn't); "
            "`sandbox.copy` brings in files git ignores"
        )
    raise ConfigError(
        f"{path}: `sandbox.workspace` is gone: the agent always works in a clone "
        "of the folder's repository (what `isolated` was); remove the line"
    )


def _network_gone(data: dict[str, Any], path: Path) -> None:
    """`sandbox.network`: the sandbox reaches the services listed, never a
    whole network; one named is refused."""
    if "sandbox.network" not in data:
        return
    if data["sandbox.network"] in (None, ""):
        _unneeded(path, "sandbox.network")
        return
    raise ConfigError(
        f"{path}: `sandbox.network` is gone: joining a whole Docker network "
        "gave the agent every container on it. Remove the line and use "
        "`sandbox.services`: the compose services of this folder the agent "
        "may reach by name (`sandbox.projects` for another project's)"
    )


def _host_access_gone(data: dict[str, Any], path: Path) -> None:
    """`security.host_access`: `security.host_ports` lists the ports of this
    machine the sandbox reaches, nothing else of it; `true` is refused."""
    if "security.host_access" not in data:
        return
    if data["security.host_access"] is False:
        _unneeded(path, "security.host_access")
        return
    if data["security.host_access"] is True:
        raise ConfigError(
            f"{path}: `security.host_access: true` is gone: it opened this "
            "machine and the local network. Write the ports of this machine "
            "the sandbox may reach instead (at host.docker.internal), e.g. a "
            "database you run here:\n  security:\n    host_ports: [5432]"
        )
    raise ConfigError(
        f"{path}: `security.host_access` must be false, which it now always "
        "is: the sandbox never reaches this machine or the local network but "
        "the ports `security.host_ports` lists; remove the line"
    )


MAX_PORT = 65535


def _host_ports(data: dict[str, Any], path: Path) -> list[int]:
    """security.host_ports: TCP port numbers, each once, sorted."""
    value = data.get("security.host_ports")
    if value is None:
        return []
    ports = value if isinstance(value, list) else [value]
    for port in ports:
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 0 < port <= MAX_PORT
        ):
            raise ConfigError(
                f"{path}: `security.host_ports`: {port!r} is not a port: a list "
                "of numbers from 1 to 65535, e.g. [5432, 6379]"
            )
    return sorted(set(ports))


def _mcp_log(data: dict[str, Any], path: Path) -> str:
    """security.mcp_log; YAML reads a bare `off` as false."""
    if data.get("security.mcp_log") is False:
        return MCP_LOG_OFF
    return _choice(data, "security.mcp_log", MCP_LOG_LEVELS, path)


def _mcp_log_mask(data: dict[str, Any], path: Path) -> list[str]:
    """security.mcp_log_mask: parameter names, each with a letter or digit
    to match by (one without would match every name)."""
    names = _str_list(data, "security.mcp_log_mask", path)
    for name in names:
        if not re.search(r"[A-Za-z0-9]", name):
            raise ConfigError(
                f"{path}: `security.mcp_log_mask`: {name!r} is not a parameter "
                "name: letters and digits, e.g. [customer_id]"
            )
    return names


def _choice(
    data: dict[str, Any], key: str, choices: tuple[str, ...], path: Path
) -> str:
    value = data.get(key)
    if value is None or value == "":
        return choices[0]
    if value not in choices:
        raise ConfigError(f"{path}: `{key}` must be one of: {', '.join(choices)}")
    return str(value)


def _git(data: dict[str, Any], path: Path) -> dict[str, Any]:
    value = data.get("git")
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{path}: `git` must be a mapping (identity, access)")
    unknown = sorted(set(value) - {"identity", "access"})
    if unknown:
        raise ConfigError(
            f"{path}: git: only `identity` and `access` (not {', '.join(unknown)})"
        )
    return value


def _git_identity(git: dict[str, Any], path: Path) -> dict[str, str]:
    values = _str_map(git, "identity", path)
    unknown = sorted(set(values) - {"name", "email"})
    if unknown:
        raise ConfigError(
            f"{path}: git.identity: only `name` and `email` (not {', '.join(unknown)})"
        )
    return {k: v for k, v in values.items() if v}


def _folder_id(root: Path) -> str:
    digest = hashlib.sha256(str(root).encode()).hexdigest()[:6]
    found = instance()
    return f"{found + '-' if found else ''}{docker_name(root.name)}-{digest}"


def _managers(what: str) -> str:
    """ "1Password token": of any password manager agbox reads."""
    from . import providers

    return " or ".join(f"{m.title} {what}" for m in providers.MANAGERS)


def _token_entry(
    entry: dict[str, Any], name: str, scope: str, base: Path, where: str
) -> Auth:
    """A `token:` entry: stored by agbox, or read from a password manager (with
    `user:` when the field holds the token alone)."""
    from . import providers

    token, user, kind = entry["token"], entry.get("user"), entry.get("kind")
    if kind not in (None, KIND_TOTP):
        raise ConfigError(
            f"{where}: kind: `{KIND_TOTP}` (a 2FA secret), or leave it out"
        )
    if token == TOKEN_STORED:
        if "user" in entry:
            raise ConfigError(
                f"{where}: `user` goes with a {_managers('token')}; a stored one "
                f"holds its user name (`agbox auth set {name}`)"
            )
        return Auth(name, scope, base, kind=kind)
    if providers.manager_of(token) is None:
        raise ConfigError(
            f"{where}: token: `{TOKEN_STORED}` (kept on this machine: `agbox "
            f"auth set {name}`) or "
            + " or ".join(
                f"a {m.title} secret reference "
                f'("{m.reference_form}": {m.reference_note})'
                for m in providers.MANAGERS
            )
            + "; the token itself is never written here"
        )
    if user is not None and not (
        providers.manager_of(user) is not None
        or (isinstance(user, str) and USER_NAME.fullmatch(user))
    ):
        raise ConfigError(
            f"{where}: user: a user name or email, or "
            + " or ".join(
                f'a {m.title} secret reference ("{m.user_form}")'
                for m in providers.MANAGERS
            )
        )
    return Auth(name, scope, base, reference=token, user=user, kind=kind)


def _auth(data: dict[str, Any], path: Path, scope: str, base: Path) -> dict[str, Auth]:
    value = data.get("auth")
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{path}: `auth` must be a mapping of names to credentials")
    found = {}
    for name, entry in value.items():
        where = f"{path}: auth: `{name}`"
        if not isinstance(name, str) or not AUTH_NAME.fullmatch(name):
            raise ConfigError(f"{where}: a name is letters, digits, `-` and `_`")
        if isinstance(entry, dict) and "ssh" in entry:
            from .gitrepos import HOW_TO_GET

            raise ConfigError(
                f"{where}: `ssh:` is gone: the sandbox reaches every remote over "
                "HTTPS, an SSH one too, with a token agbox's proxy adds. Make a "
                f"token for the repository ({HOW_TO_GET}), then write "
                f"`token: {TOKEN_STORED}` in place of `ssh:` and store it: `agbox "
                f"auth set {name}` (documentation/git-and-credentials.md)"
            )
        if (
            not isinstance(entry, dict)
            or "token" not in entry
            or not (set(entry) <= {"token", "user", "kind"})
        ):
            from . import providers

            forms = " or ".join(
                f'`token: "{m.reference_form}"`' for m in providers.MANAGERS
            )
            raise ConfigError(f"{where}: give `token: {TOKEN_STORED}` (or {forms})")
        found[name] = _token_entry(entry, name, scope, base, where)
    return found


def _global_auth() -> dict[str, Auth]:
    """`auth` of your global settings, for folders with settings of their own."""
    folder = global_dir()
    path = settings_file(folder)
    if path is None:
        return {}
    try:
        data = parse(path.read_text(encoding="utf-8")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise ConfigError(f"{path}: {error}") from None
    if not isinstance(data, dict):
        return {}
    return _auth(data, path, GLOBAL_SCOPE, folder)


def _access(git: dict[str, Any], path: Path, auth: dict[str, Auth]) -> dict[str, str]:
    """git.access: remote name -> auth name. Remotes alone: every remote
    (`"*"`) and repository patterns or URLs are refused."""
    access = _str_map(git, "access", path)
    for key, name in access.items():
        if key == "*" or any(c in key for c in "/*?[@ "):
            raise ConfigError(
                f"{path}: git.access: `{key}`: name the remote (`origin: {name}`; "
                "an added project's as `PROJECT:REMOTE`); every remote (`*`), "
                "repository patterns and URLs are gone, so that each credential "
                "goes only to remotes you named, each pinned with its URL"
            )
        if name not in auth:
            raise ConfigError(
                f"{path}: git.access: `{key}` uses `{name}`, which `auth` doesn't "
                f"have ({', '.join(auth) or 'none'})"
            )
    return access


def _login_gone(data: dict[str, Any], path: Path) -> None:
    """`agent.login`: the agent's login is always kept on this machine (what
    `host` was), and agbox's proxy adds it; `sandbox` is refused."""
    if "agent.login" not in data:
        return
    if data["agent.login"] == "host":
        _unneeded(path, "agent.login")
        return
    if data["agent.login"] == "sandbox":
        raise ConfigError(
            f"{path}: `agent.login: sandbox` is gone: the agent never holds its "
            "login now; it stays on this machine and agbox's proxy adds it to "
            "the agent's API calls. Remove the line and store a token: "
            "`agbox token setup` (runs `claude setup-token` in a throwaway "
            "container), `claude setup-token` here then `agbox token set`, or "
            "`agbox token set` with an Anthropic API key"
        )
    raise ConfigError(
        f"{path}: `agent.login` is gone: the agent's login is always kept on "
        "this machine (what `host` was); remove the line"
    )


def _bool(data: dict[str, Any], key: str, path: Path, default: bool = False) -> bool:
    value = data.get(key)
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ConfigError(f"{path}: `{key}` must be true or false")
    return value


def _str_map(data: dict[str, Any], key: str, path: Path) -> dict[str, str]:
    value = data.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(
        isinstance(k, str) and isinstance(v, (str, int, float))
        for k, v in value.items()
    ):
        raise ConfigError(f"{path}: `{key}` must be a mapping of names to values")
    return {k: str(v) for k, v in value.items()}


def _copy(data: dict[str, Any], path: Path) -> list[str]:
    """sandbox.copy: paths relative to the folder, inside it, each once."""
    found: list[str] = []
    for entry in _str_list(data, "sandbox.copy", path):
        text = entry.strip().rstrip("/")
        parts = PurePosixPath(text).parts
        if not text or text.startswith("/") or ".." in parts or "\\" in text:
            raise ConfigError(
                f"{path}: `sandbox.copy`: {entry!r} must be a path inside the "
                "folder, relative to it (no leading /, no ..)"
            )
        normal = str(PurePosixPath(*parts))
        # A disk may ignore letter case: .GIT is the git directory there.
        if normal == "." or parts[0].casefold() == ".git":
            raise ConfigError(
                f"{path}: `sandbox.copy`: {entry!r} would copy the folder or its "
                "git directory; name the files and folders git doesn't hold"
            )
        if normal not in found:
            found.append(normal)
    return found


def _str_list(data: dict[str, Any], key: str, path: Path) -> list[str]:
    value = data.get(key)
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list) or not all(
        isinstance(v, (str, int, float)) for v in value
    ):
        raise ConfigError(f"{path}: `{key}` must be a list of strings")
    return [str(v) for v in value]
