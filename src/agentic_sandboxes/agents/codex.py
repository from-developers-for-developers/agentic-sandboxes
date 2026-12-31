# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from typing import Any

from . import HEADER_BEARER, Agent, Credential, CredentialKind, McpServers

_REGISTRY = "https://registry.npmjs.org/@openai/codex"
_FIELD = "python3 -I -c 'import json, sys; {}' /tmp/codex.json"
# The registry's checksum ("sha512-<base64>") against what was downloaded.
_CHECK = (
    "python3 -I -c 'import base64, hashlib, sys; "
    'data = open(sys.argv[1], "rb").read(); '
    "sum = base64.b64encode(hashlib.sha512(data).digest()).decode(); "
    'sys.exit(sys.argv[2] != "sha512-" + sum and "codex: bad checksum")\' '
    '/tmp/codex.tgz "$sum"'
)


def _field(*keys: str) -> str:
    """The shell's `$(...)` of a value in the registry's answer."""
    path = "".join(f'["{key}"]' for key in keys)
    return f"$({_FIELD.format(f'print(json.load(open(sys.argv[1])){path})')})"


def _mcp_settings(
    servers: McpServers, environment: dict[str, str], passed: tuple[str, ...]
) -> dict[str, Any]:
    """agent.mcp's servers as config.toml's `mcp_servers`. `args`, `enabled`
    are always said: a server of the same name in the folder's own
    .codex/config.toml would fill in what is left out."""
    found = {}
    for name, entry in servers.items():
        if "url" in entry:
            server = {
                "url": entry["url"],
                "http_headers": entry.get("headers", {}),
            }
            if "headersHelper" in entry:
                server["http_headers_helper"] = entry["headersHelper"]
        else:
            server = {
                "command": entry["command"],
                "args": entry.get("args", []),
                "env": {**environment, **entry.get("env", {})},
                # Codex starts a server with hardly any of its own variables:
                # without these it wouldn't find the proxy.
                "env_vars": list(passed),
            }
        found[name] = {**server, "enabled": True}
    return {"mcp_servers": found}


def _mcp_allowed(servers: McpServers) -> dict[str, Any]:
    """requirements.toml's `mcp_servers`: Codex starts a server only when it is
    listed there with the same command and arguments, or the same URL."""
    allowed: dict[str, Any] = {}
    for name, entry in servers.items():
        if "url" in entry:
            identity: dict[str, Any] = {"url": entry["url"]}
        else:
            args = [{"match": "exact", "value": arg} for arg in entry.get("args", [])]
            identity = {"command": {"executable": entry["command"], "args": args}}
        allowed[name] = {"identity": identity}
    return {"mcp_servers": allowed}


CODEX = Agent(
    name="codex",
    title="Codex",
    # npm's package for this machine, without npm: a static binary and the tools
    # it brings (rg), which it finds beside itself.
    install=[
        "case $(uname -m) in aarch64|arm64) arch=arm64;; x86_64|amd64) arch=x64;; "
        '*) echo "codex: no build for $(uname -m)" >&2; exit 1;; esac',
        f"curl -fsSL {_REGISTRY}/{{version}} -o /tmp/codex.json",
        "version=" + _field("version"),
        f'curl -fsSL "{_REGISTRY}/$version-linux-$arch" -o /tmp/codex.json',
        "url=" + _field("dist", "tarball"),
        "sum=" + _field("dist", "integrity"),
        'curl -fsSL "$url" -o /tmp/codex.tgz',
        _CHECK,
        "rm -rf /opt/codex",
        "mkdir -p /opt/codex",
        "tar -xzf /tmp/codex.tgz -C /opt/codex --strip-components=1 --no-same-owner",
        "chmod -R go+rX,go-w /opt/codex",
        "ln -sf /opt/codex/vendor/*/bin/codex /usr/local/bin/codex",
        "rm -f /tmp/codex.json /tmp/codex.tgz",
        "codex --version",
    ],
    latest_url=f"{_REGISTRY}/latest",
    latest_key="version",
    command=["codex"],
    # Without a conversation in the folder it starts a new one by itself.
    resume=["resume", "--last"],
    resume_failed=None,
    env={
        # Keeps the settings and history in one persisted folder.
        "CODEX_HOME": "/home/agent/.codex",
    },
    home_dirs=[".codex"],
    # Over the user's own config.toml, as Claude's managed settings are.
    managed_settings="/etc/codex/managed_config.toml",
    default_settings={
        # Codex's own command sandbox only gets in the way inside agbox, which
        # is the sandbox (and refuses what that one needs).
        "sandbox_mode": "danger-full-access",
        # agbox upgrades it with the image (agent.upgrade).
        "check_for_update_on_startup": False,
        # No telemetry or other non-essential traffic.
        "analytics": {"enabled": False},
        "feedback": {"enabled": False},
        "features": {
            # The ChatGPT account's connected apps and plugins: the proxy
            # doesn't give them the login.
            "apps": False,
            "plugins": False,
            # The background server runs from a copy of Codex in ~/.codex, which
            # the home volume keeps when the image gets a newer one.
            "daemon_auto_start": False,
        },
    },
    managed_mcp="/etc/codex/requirements.toml",
    mcp_file=_mcp_allowed,
    # Nor does that copy update itself, should a server be started by hand.
    # Codex ignores this one in managed_config.toml.
    managed_mcp_defaults={"features": {"daemon_updates": False}},
    mcp_settings=_mcp_settings,
    mcp_types=("http",),
    skills_dir=".codex/skills",
    skill_sign="$",
    # Not AGENTS.md, which many agents read.
    markers=[".codex"],
    # What strict outbound lists for it, beside the defaults.
    domains=("chatgpt.com", "api.openai.com"),
    # Codex insists on its real addresses, so agbox's proxy opens its
    # connections to them (`opened`) instead of standing in for the API.
    credential=Credential(
        api_host="chatgpt.com",
        opened=True,
        # What Codex's own work needs. The login opens the whole ChatGPT
        # account, so nothing else of it: not Codex cloud (wham/tasks), the
        # account's conversations, files, connected apps or plugins.
        paths=(
            "POST:/backend-api/codex/responses",
            "POST:/backend-api/codex/responses/compact",
            "GET:/backend-api/codex/models",
            "POST:/backend-api/codex/alpha/search",
            "POST:/backend-api/codex/images/generations",
            "POST:/backend-api/codex/images/edits",
            "POST:/backend-api/codex/memories/trace_summarize",
            "GET:/backend-api/wham/accounts/check",
            "GET:/backend-api/wham/config/bundle",
            "GET:/backend-api/wham/settings/user",
            "GET:/backend-api/wham/usage",
            "POST:/backend-api/wham/statsig/bootstrap",
        ),
        kinds=(
            CredentialKind(
                title="ChatGPT login",
                # chatgptlogin.Login.text's: never typed, `setup` makes it.
                prefix="{",
                header=HEADER_BEARER,
                login=True,
            ),
            CredentialKind(
                title="OpenAI API key",
                prefix="sk-",
                placeholder="sk-agbox-placeholder-the-proxy-adds-the-key",
                header=HEADER_BEARER,
                api_host="api.openai.com",
                paths=(
                    "POST:/v1/responses",
                    "POST:/v1/responses/compact",
                    "GET:/v1/models",
                    "POST:/v1/alpha/search",
                    "POST:/v1/images/generations",
                    "POST:/v1/images/edits",
                    "POST:/v1/memories/trace_summarize",
                ),
            ),
        ),
        how_to_get=(
            "`agbox token setup codex` (signs in to ChatGPT in a throwaway "
            "container), or `agbox token set codex` with an OpenAI API key"
        ),
        stored_login=".codex/auth.json",
        setup=("codex", "login", "--device-auth"),
        setup_file=".codex/auth.json",
    ),
    settings_env=("shell_environment_policy", "set"),
    all_permissions={"approval_policy": "never"},
)
