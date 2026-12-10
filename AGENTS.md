# agentic-sandboxes

agbox runs coding agents in a Docker sandbox that sees one folder and nothing
else. Before changing code, read
[documentation/python-agent-rules.md](documentation/python-agent-rules.md):
every change keeps the sandbox invariants listed there. Run `scripts/test`
before handing work back; a change to what the sandbox allows or refuses is
also tried in a real container.

@documentation/AGBOX.md
@WW_AGENT_INSTRUCTIONS.md

Follow the rules in AGBOX-RULES.md.
