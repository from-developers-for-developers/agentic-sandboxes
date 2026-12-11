# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from . import Agent, Credential

CLAUDE = Agent(
    name="claude",
    title="Claude Code",
    # The native installer puts a launcher in ~/.local/bin of the user running it;
    # copy the binary to a system path so the unprivileged agent user can run it.
    # Updates come with `agbox install`, so the self-updater is switched off.
    install=[
        "curl -fsSL https://claude.ai/install.sh | bash",
        "cp -L /root/.local/bin/claude /usr/local/bin/claude",
        "rm -rf /root/.local/bin/claude /root/.local/share/claude",
    ],
    command=["claude"],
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
    # as a Bearer token; it needs no refreshing.
    credential=Credential(
        api_host="api.anthropic.com",
        base_url_variable="ANTHROPIC_BASE_URL",
        token_variable="CLAUDE_CODE_OAUTH_TOKEN",
        placeholder="sk-ant-oat01-agbox-placeholder-the-proxy-adds-the-token",
        paths=("/v1/messages", "/v1/models"),
        how_to_get="run `claude setup-token` on this machine, then `agbox token set`",
        stored_login=".claude/.credentials.json",
        token_prefix="sk-ant-",
    ),
    settings_env="env",
)
