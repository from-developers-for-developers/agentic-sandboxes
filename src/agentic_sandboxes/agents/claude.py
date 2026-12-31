# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from . import HEADER_API_KEY, HEADER_BEARER, Agent, Credential, CredentialKind

CLAUDE = Agent(
    name="claude",
    title="Claude Code",
    # The native installer puts a launcher in ~/.local/bin of the user running it;
    # copy the binary to a system path so the unprivileged agent user can run it.
    # agbox upgrades it with the image (agent.upgrade), so the self-updater is
    # switched off.
    install=[
        "curl -fsSL https://claude.ai/install.sh | bash -s {version}",
        "cp -L /root/.local/bin/claude /usr/local/bin/claude",
        "rm -rf /root/.local/bin/claude /root/.local/share/claude",
    ],
    # Where install.sh itself looks.
    latest_url="https://downloads.claude.ai/claude-code-releases/latest",
    command=["claude"],
    # Without a conversation in the folder (those of `claude -p` don't count)
    # it says "No conversation found to continue", message or not.
    resume=["--continue"],
    resume_failed=1,
    env={
        # Keeps the login, settings, plugins and history in one persisted folder.
        "CLAUDE_CONFIG_DIR": "/home/agent/.claude",
        "DISABLE_AUTOUPDATER": "1",
        # No telemetry, error reports or other non-essential traffic.
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    },
    home_dirs=[".claude"],
    managed_settings="/etc/claude-code/managed-settings.json",
    # Once this file exists Claude Code uses its servers alone: no .mcp.json,
    # no `claude mcp add`.
    managed_mcp="/etc/claude-code/managed-mcp.json",
    # Claude's own command sandbox only gets in the way inside agbox, which is
    # the sandbox. Permission prompts stay as they are unless agbox.yaml says otherwise.
    default_settings={"sandbox": {"enabled": False}},
    markers=[".claude", "CLAUDE.md", ".mcp.json"],
    skills_dir=".claude/skills",
    # A subscription token from `claude setup-token`, which Claude Code sends
    # as a Bearer token and needs no refreshing, or an Anthropic API key,
    # which it sends as x-api-key.
    credential=Credential(
        api_host="api.anthropic.com",
        base_url_variable="ANTHROPIC_BASE_URL",
        paths=("/v1/messages", "/v1/models"),
        kinds=(
            CredentialKind(
                title="subscription token",
                prefix="sk-ant-oat",
                variable="CLAUDE_CODE_OAUTH_TOKEN",
                placeholder="sk-ant-oat01-agbox-placeholder-the-proxy-adds-the-token",
                header=HEADER_BEARER,
            ),
            CredentialKind(
                title="Anthropic API key",
                prefix="sk-ant-api",
                variable="ANTHROPIC_API_KEY",
                placeholder="sk-ant-api03-agbox-placeholder-the-proxy-adds-the-key",
                header=HEADER_API_KEY,
            ),
        ),
        how_to_get=(
            "`agbox token setup` (runs `claude setup-token` in a throwaway "
            "container), or `claude setup-token` on this machine then `agbox token "
            "set`, or `agbox token set` with an Anthropic API key"
        ),
        stored_login=".claude/.credentials.json",
        token_prefix="sk-ant-",
        setup=("claude", "setup-token"),
    ),
    settings_env=("env",),
    # Without one, Claude Code starts a `claude setup-token` login on Sonnet.
    default_model="opus",
    own_settings=".claude/settings.json",
    models=r"(claude-|opus|sonnet|haiku|fable|best)[A-Za-z0-9.\[\]-]*",
    all_permissions={"permissions": {"defaultMode": "bypassPermissions"}},
)
