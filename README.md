# agentic-sandboxes

`agentic-sandboxes` (command: `agbox`) runs a coding agent in a Docker
sandbox that works in its own clone of one git repository and sees nothing
else of your machine. Only its commits come out, when you fetch them. It
fits next to an existing Docker Compose setup. Today it
supports **Claude Code** and, newly, **Codex**; it is
built so other agents can follow.

What it protects:

- **Your machine**: the agent works in a clone of the folder's repository,
  not the folder itself, and sees nothing else: not your home folder, your
  SSH keys or your other projects. Nothing it writes reaches your folder
  but the commits you fetch and the files you choose to store (or, if you turn
  on `sandbox.shared: live`, those it leaves in `.agbox/shared`), and it can't
  become root.
- **The secrets in the folder**: `.env`, keys and other files you hide look
  empty inside; the agent's login (a Claude token, a ChatGPT login or an API key) stays on your
  machine, and so do your tokens for git and tools like `gh`: used for the
  agent but never handed to it.
- **Where data can go**: only the domains on your list, never your machine
  (but the ports you list) or your local network; settings the agent could change are shown to you
  before the next start.

> **Beta.** `agbox.yaml` and the commands may still change between releases;
> [CHANGELOG.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/CHANGELOG.md)
> says when. Report problems at
> [GitHub Issues](https://github.com/from-developers-for-developers/agentic-sandboxes/issues),
> and a way out of the sandbox privately, as
> [SECURITY.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/SECURITY.md)
> describes.

![agbox init in a small project](https://raw.githubusercontent.com/from-developers-for-developers/agentic-sandboxes/main/documentation/demo.gif)

## Quick start

You need Python 3.10 or newer, [pipx](https://pipx.pypa.io/), and Docker
with Compose v2 (Docker Desktop, OrbStack, Colima or Docker Engine) on macOS
or Linux.

```console
pipx install agentic-sandboxes
cd ~/Projects/shop            # a git repository, or a folder of them
agbox
```

The first `agbox` in a folder sets it up: it checks Docker, looks at what is
there, and proposes the settings, to take with one key or go through one by
one. Then it offers to store the agent's login on your machine (with
`claude setup-token`, here or in a throwaway container when Claude isn't
installed, or a token or API key you paste; `agbox token setup` later) and
starts the agent; the first start builds the sandbox image (a minute or two).

```text
   ▄▀█ █▀▀ █▄▄ █▀█ ▀▄▀
   █▀█ █▄█ █▄█ █▄█ █░█

   agentic-sandboxes
   Setting up a sandbox for /Users/me/Projects/shop

 ╭─ proposed from what is here ────────────────────────────────────╮
 │ agents     Claude Code                                          │
 │ base       agbox default (debian:bookworm-slim)                 │
 │ reaches    no services                                          │
 │ hidden     .env, *.key, id_rsa, id_ed25519, secrets/            │
 │ commits as you (from git)                                       │
 │ internet   strict: Claude, git hosts, package registries        │
 │ git        origin → token, kept on this machine (auth `github`) │
 │ rules      AGBOX-RULES.md, from CLAUDE.md                       │
 ╰─────────────────────────────────────────────────────────────────╯
  ❯ ● Use these  recommended
    ○ Let the agent set it up  it reads the project, asks you, proposes the rest
    ○ Go through each setting
    ○ Cancel  write nothing
```

"Let the agent set it up" asks you nothing more about settings: agbox writes
safe defaults, tells you what the agent will be able to read (all git holds
here, nothing it ignores) and, once you agree, starts it. The agent explores
the project, asks you in the chat what it can't work out, and proposes the
whole configuration; you see it in your terminal, decide, and give any token
there, never to the agent.

In a folder that is not a repository it offers to make it one and commit
what is there, with what is hidden from the agent kept out; in a folder of
repositories (`~/Projects` holding `shop/` and `billing/`) it proposes one
sandbox of them all, each repository its own clone (see
[documentation/projects.md](documentation/projects.md#a-folder-of-repositories)).

It writes `agbox.yaml`, with a comment on every setting; commit it. Your
own settings (credentials, git identity) go to `agbox.local.yaml`,
kept out of git. Run `agbox init` again to change some settings: it proposes
what is set and keeps the rest.
`agbox init --global` instead sets up one sandbox for every folder without
its own settings.

At the first start the agent checks what the project needs (tools, versions,
services, domains) and proposes what its sandbox is missing, and the commands
that set the project up for everyone (`sandbox.setup`). When you type
`/exit`, agbox shows each change by itself with the agent's reason, and
applies them, rebuilds and lets the agent check the result only if you agree
to every one. The hosts it suggests (registries, documentation, APIs) are among
them.
Later, `/agbox-setup` in the agent does the same for whatever is missing
(Codex calls skills with `$`: `$agbox-setup`).
`/agbox-security-check` has the agent check from the inside that the sandbox
holds, and list the secrets still readable in it (by place, never value).

To exchange files without git, put them in `.agbox/shared`, which is there on
both sides and git ignores: `agbox push` and each start send yours in, `agbox
pull` shows the agent's and asks what to store. With `sandbox.shared: live` in
`agbox.local.yaml` they cross by themselves within seconds, the agent's
unreviewed (see
[isolated-workspace.md](documentation/isolated-workspace.md#the-shared-folder)).

## Everyday commands

| Command | What it does |
| --- | --- |
| `agbox` | Start the agent here (sets the folder up the first time). |
| `agbox resume` | Start the agent where its last session here ended. For an older one: `agbox agent -- --resume`, which lists them. |
| `agbox upgrade` | Get the agent's latest version into this folder's image now. A start does it by itself, checking once a day, unless `agent.upgrade: false`. |
| `agbox allow DOMAIN` | Let the sandbox reach a domain; applies at once. `agbox blocked` lists what was refused. |
| `agbox egress-log` | Where the sandbox's connections went and how much was sent, the most first (with `outbound: strict`). |
| `agbox mcp-log` | The agent's calls to remote MCP servers, once `security.mcp_log` is `short` or `full`. |
| `agbox token setup` | Get the agent's token with `claude setup-token` in a throwaway container and store it on this machine; `agbox token set` stores one you paste (or an Anthropic API key). For Codex, add `codex`: it signs in to ChatGPT, or takes an OpenAI API key. |
| `agbox auth set NAME` | Store a token of `auth` (for git, an MCP server, `gh`) on this machine; also asked for at the first start. |
| `agbox auth show NAME` | The password agbox made for a new test user (`security.inject`'s `{created}`). |
| `agbox auth 1password set` | Read `op://` tokens with a 1Password service account, which reads only its own vaults, instead of through the 1Password app. |
| `agbox my` | Your personal sandbox, for no project, from any folder, with Claude Code or Codex; files go through `~/.agbox/my/files`. Other commands work there too: `agbox my resume`. |
| `agbox bash` | A shell in the running sandbox. |
| `agbox approve` | Accept changed settings after reviewing them (asked at the start in a terminal). |
| `agbox reset` | Stop this folder's sandboxes and remove its image; `--all` also the agent's home (settings, history), approvals and logs, asking apart about `sandbox.folders`. |
| `agbox git` | Look through the agent's branches and new commits with the arrow keys; check a branch out, or take it as your own. |
| `agbox pull` | From the sandbox: its branches, as `agbox/<branch>` here, and what the agent changed in `.agbox/shared` and `sandbox.copy`, stored once you agree. |
| `agbox push` | Into the sandbox: your commits, your uncommitted work, `.agbox/shared` and `sandbox.copy`, now. What the agent changed there is not replaced without `--force`. |
| `agbox enable ssh` | Let Claude's or Codex's desktop app work in this sandbox; see [ssh-apps.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/ssh-apps.md). |
| `agbox -v` | Say what a slow start is doing: each step with its time, and the docker commands (also `AGBOX_VERBOSE=1`). |

`agbox --help` lists the rest.

## A typical agbox.yaml

```yaml
agent:
  use: [claude]               # the agents this folder may run; the first is the default
sandbox:
  image: service:app          # build on what the compose service `app` uses
  install:                    # commands run as root while the image is built
    - apt-get update && apt-get install -y --no-install-recommends jq
  setup:                      # commands run in the clone, as the agent, before it starts
    - npm ci
  services: [mysql]           # compose services the agent may reach by name
security:
  outbound: strict            # only the domains on your list (`agbox allow`)
  host_ports: []              # this machine's ports it may reach; nothing else of it
  hidden:                     # these look empty to the agent
    - .env
    - "*.key"
    - secrets/
  replace:                    # shown in place of the real file, read-only
    .env: .env.agbox          # a .env with local values only
```

And your own `agbox.local.yaml`, kept out of git:

```yaml
auth:                         # tokens, by a name of your choice
  deploy:
    token: stored             # kept on this machine (`agbox auth set deploy`)
git:
  access:                     # which token each remote uses (over HTTPS, an SSH one too)
    origin: deploy
agent:
  env:                        # variables for the agent (no secrets: it reads them)
    APP_ENV: testing
sandbox:
  memory: 8g                  # this machine's: the sandbox's memory limit
  mounts:                     # folders of this machine it may read, read-only
    - ~/Projects/shared-lib
security:
  api_tokens:                 # tokens for tools such as gh; the proxy adds them
    api.github.com: {auth: deploy}
  inject:                     # secrets for a test login; the script holds placeholders
    - url: https://login.example.com/session
      fields: {password: "{staff-password}"}
  limits:                     # sites only these methods reach: read-only smoke tests
    www.example.com: {methods: [GET, HEAD]}
```

Every setting is in [configuration.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/configuration.md); git
remotes and tokens in
[git-and-credentials.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/git-and-credentials.md).

## What it doesn't protect

- **What the agent can do with what you give it**: it can push to a
  repository its credential opens, send what it reads to an allowed domain,
  and commit anything in its clone. Review its work before you run it.
- **The services you let it reach**: whatever they hold, the
  agent can read and change.
- **Docker itself**: the sandbox is a container, not a virtual machine; a
  flaw in Docker or the kernel could let it out.

[limitations.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/limitations.md) has the full list, and what
agbox does not do yet.

## Documentation

- [configuration.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/configuration.md): every setting,
  global settings, `agbox.local.yaml`, the outbound list.
- [git-and-credentials.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/git-and-credentials.md): remotes
  over HTTPS, tokens, host aliases, several remotes.
- [ssh-apps.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/ssh-apps.md): Claude's
  and Codex's desktop apps in the sandbox, and whose login they use there.
- [how-it-works.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/how-it-works.md): what the agent gets,
  approvals, the proxy, the image.
- [limitations.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/limitations.md): what the sandbox does not
  protect against.
- [AGBOX.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/AGBOX.md): a page to copy into your project, for
  your agent and your scripts.
- [development.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/development.md): running from a checkout,
  tests, releases and branches.

Related projects: [Docker Sandboxes](https://docs.docker.com/ai/sandboxes/)
(a microVM per agent),
[Claude Code dev container](https://code.claude.com/docs/en/devcontainer)
(Anthropic's reference container), and
[kanaka/contagent](https://github.com/kanaka/contagent). agentic-sandboxes
focuses on keeping secrets inside the folder out of reach, and on working
next to an existing Docker Compose setup.

## License

agentic-sandboxes is free software licensed under the GNU General Public
License v3.0 or later. See [LICENSE](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/LICENSE). Using it to run an agent on
another project does not by itself impose the GPL on that project or on
anything the agent produces from it.
