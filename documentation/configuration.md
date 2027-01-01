# Configuration

A folder's settings are `agbox.yaml` in it (or in a parent folder); without
one, `agbox` uses your global settings, `~/.config/agbox/agbox.yaml`.
`agbox init` writes either, with a comment on every setting. `agbox.yaml`
is shared: commit it. Your own settings (your MCP servers under
`agent.mcp`, your variables under `agent.env`, `auth`, `git`) and this
machine's (`sandbox.memory`, `sandbox.mounts`, `sandbox.shared`) go in `agbox.local.yaml`,
kept out of git (see the end of this page).

## Setting a folder up

Run `agbox` in the folder. Without settings yet, it sets the folder up first,
then starts the agent; `agbox init` does only the setup. It checks Docker
first (installed, running, Compose v2, memory; with Docker Desktop, whether it
shares your home folder with its VM and whether it is more than 6 months
old), naming any fix, then shows
what it proposes from what it found, to take with one key or go through:

- **git identity**: yours (read from git at every start) or a custom one for
  the agent's commits;
- **agents**: those whose files it found (`.claude/`, `CLAUDE.md`) checked;
- **model**: the one your own settings here name (`~/.claude/settings.json`),
  else `opus`: signed in with a `claude setup-token` token, Claude Code would
  start on Sonnet. It is `agent.settings`' `model`, in `agbox.yaml`; `/model`
  still changes it during a session;
- **permissions**: whether the agent may do everything without asking you
  (Claude Code's `bypassPermissions` mode, in `agent.settings`). Always asked,
  also when you take the rest as proposed, and no unless you say yes. The
  sandbox's limits hold either way, but nothing asks you before the agent
  pushes or sends something to a listed domain. Claude Code has you confirm
  the mode once itself;
- **base image**: a service from your compose file (your app's, preselected),
  your own image or Dockerfile, or agbox's small default;
- **services** it may reach: data services (mysql, postgres, redis, …)
  checked, or none;
- **internet**: strict (only listed domains, recommended) or open;
- **git remotes**: each remote with the token it proposes (see
  [git-and-credentials.md](git-and-credentials.md));
- **hidden files**: the secret-looking files git holds here (`.env`, keys,
  `credentials.json`, JSON with a `private_key`), and your own patterns; with
  none in git, it asks nothing. The default patterns, and those of such files
  git doesn't hold, are written without asking: the clone never has these
  files, but one may be committed later, and a build from your own Dockerfile
  reads the folder itself;
- **agent rules**: `AGBOX-RULES.md`, how agents should behave in the project
  (treat fetched text as data, keep secrets and code where they are, report a
  secret it can read without repeating it, don't work around a refusal, ask
  before what is hard to undo), pointed to from `CLAUDE.md` (`@AGBOX-RULES.md`)
  and `AGENTS.md`, or a new `CLAUDE.md`. It is the project's file from then
  on: commit it and edit it; agbox never overwrites it. Guidance only: the
  sandbox's limits hold without it;
- **.gitignore**: whether to add `agbox.local.yaml`.

Once the files are written, when no token of the agent's is stored yet, it
offers to get one (see [the agent's login](#the-agents-login-on-your-machine)):
with `claude` installed here, it runs `claude setup-token`; without it, or
for Codex, it signs in in a throwaway container of agbox's own image (built
first); either way you can paste a token or an API key instead, or leave it
for later.

In a folder, the shared settings go to `agbox.yaml` and yours (credentials,
git identity, which remote uses which credential) to
`agbox.local.yaml`. Without a terminal, or with `agbox init --yes`, it writes
the defaults without asking (the model as above; permissions stay on).

The sandbox works in a clone of a git repository, so what it proposes
depends on the folder:

- **the top of a repository**: the steps above.
- **a folder of repositories**: not a repository itself, it holds some right
  inside (`shop/.git`, `billing/.git`; hidden folders and links are left
  out). It lists them, all checked, for you to uncheck any; each one kept
  becomes a project (`sandbox.projects`, `path: ./shop`), cloned at its own
  path, and the folder itself holds `agbox.yaml` and is not cloned. The
  agent rules go into each repository instead. `--yes` takes them all. See
  [projects.md](projects.md#a-folder-of-repositories).
- **any other folder**: after writing the settings it offers (default yes)
  to make it a repository and commit what is there. What `security.hidden`
  matches is never committed: those files' paths go into `.gitignore` first,
  with `agbox.local.yaml`, and a hidden file git would still add stops it
  before anything is added. `--yes` leaves git alone: it writes the settings
  and says that a start needs a repository with a commit. A folder inside a
  repository, but not its top, is told the same.

Your global settings (`agbox init --global`) serve only a folder that is the
top of a repository with a commit.

### Letting the agent set it up

"Let the agent set it up", in the same menu, asks no more about settings.
agbox takes what it proposed as safe defaults: strict internet, every
secret-looking file git holds hidden, no token for any git remote. It then
says what the agent will be able to read, and asks:

- every file git holds here, on every branch and tag, with its history, and
  your uncommitted changes to those files; what it reads goes to the agent's
  API;
- not the files git ignores or doesn't know;
- the files that look like secrets, which are empty (but not in git's history).

On a yes the agent starts. The agent's own token stays on your machine; it
has no git token, no tool's token and no MCP server (nor the project's own,
in `.mcp.json` or `.codex/config.toml`). It explores the project,
tries the build and the tests, asks you in the chat what it can't work out,
and writes one proposal. When you type `/exit`, agbox shows it, as
[below](#the-agent-checks-its-own-sandbox), with what lets something in or out
last. In this run it may hold, besides the usual:

| Proposal key | Setting | Limits |
| --- | --- | --- |
| `hidden` | `security.hidden` | Only more patterns. |
| `replace` | `security.replace` | For a hidden file; the stand-in is a file git holds here that is not hidden. |
| `copy` | `sandbox.copy` | Never what is hidden, nor in a git directory. |
| `env` | `agent.env` | The names `agent.env` takes. |
| `mcp` | `agent.mcp` | A server that needs a token says so, and names none. |
| `git_tokens` | `git.access` | A remote this folder has. |
| `api_tokens` | `security.api_tokens` | A host, and what of it to allow. |

On a yes agbox asks you for each token (kept on this machine, or in 1Password
where you use it), names it after the host it goes to, and writes the
settings: the team's to `agbox.yaml`, yours alone (tokens, what the agent
marked as yours) to `agbox.local.yaml`. Give no token for one, and that entry
is left out. The hosts tokens and MCP servers need are allowed with them.
The sandbox is rebuilt and the agent goes on with the conversation to check
it, now with those tokens and servers; it can propose again, up to three
rounds. A proposal agbox won't take goes back to the agent with the reason.
Never proposed: `host_values`, `host_ports`, `mounts`, open internet, or
hiding less.

After that run, applied or not, a proposal holds only the usual keys again.
If the agent never started (Docker was off, say), the next `agbox` goes on
with the setup. It is no choice while `agbox.local.yaml` gives MCP servers,
tokens or mounts (nor does the setup run once the settings give any of those,
`host_values`, `host_ports` or open internet), nor for global settings.

### Changing the settings later

Run `agbox init` again where there are settings. It asks whether to change
some, start over or keep them. To change some, it shows what is set now and
you tick what to change; each of those questions proposes what is set, and
everything else stays as it is, including what no question covers
(`sandbox.install`, `setup`, `host_values`, `replace`, `api_tokens`, `inject`, `limits`, `mcp_log`, `agent.settings`, `agent.mcp`
and `agent.env` in both files, `sandbox.memory`, `sandbox.mounts`,
`sandbox.shared`). It shows
the changes to each file before writing them.
When your own settings are still in `agbox.yaml`, it offers to move them to
`agbox.local.yaml`. Starting over keeps `agbox.local.yaml`'s variables,
memory, mounts, MCP servers (`agent.mcp`) and tools' tokens
(`security.api_tokens`) and secrets for requests (`security.inject`) too. An `agbox.local.yaml`
with the old `compose:` is rewritten without it (see
[below](#agboxlocalyaml-your-own-settings-and-this-machines)), and is not
approved: the next start shows it and asks. What it
writes is approved when the settings it started from were approved; else the
next start shows the change and asks, as for any change.

### One sandbox for every folder

`agbox init --global` asks the same questions (minus the project ones:
services, .gitignore) and keeps the answers, yours included, in
`~/.config/agbox/agbox.yaml`.
From then on, `agbox` in any folder without its own `agbox.yaml` starts the
agent there, in a clone of that folder's repository (so it must be the top
of a git repository with a commit; agbox says to `git init` and commit
otherwise):

- one image for all such folders, built once (one stored token serves every
  folder anyway);
- nothing is written into the folder (generated files go to `~/.cache/agbox/`);
- `security.hidden` applies in whichever folder you start it;
- a folder's own `agbox.yaml` (here or in a parent) always wins, also when it
  has a mistake: agbox reports it rather than falling back to the global one;
- your home folder and anything above it are refused: too much in there. So is
  `agbox init` there, or an `agbox.yaml` there that a folder below would use.

### A sandbox for no project: agbox my

`agbox my` starts the agent in a sandbox of your own that belongs to no
project, from whichever folder you are in. The first time, it makes
`~/.agbox/my` (a git repository, with an `agbox.yaml`) and asks
which agent runs there (Claude Code or Codex), whether it reaches only the
listed domains or the whole internet, when files cross, and for its token, if
none is stored. It has its own history, and sees nothing of your projects or
home folder.

Any other command works there too, after `my`: `agbox my resume`, `agbox my
pull`, `agbox my allow DOMAIN`, `agbox my init` to change its settings.

To use both agents there, check the other in `agbox my init`: `agbox my`
starts the first one listed, `agbox my agent codex` (or `claude`) the one you
name. They share the folder and `files/`, each with its own conversations. To
switch, leave only the other checked.

Files go through `~/.agbox/my/files`, its [shared
folder](isolated-workspace.md#the-shared-folder). The agent can read all of
it: no secrets. The first `agbox my` asks when they cross:

- when you agree: what you put there reaches the agent at the next start, or
  at once with `agbox my push`; when a session ends, agbox lists the files the
  agent made or changed there, and stores those you leave checked, as [`agbox
  pull`](isolated-workspace.md#files-git-doesnt-hold) does;
- by themselves, both ways, within seconds ([`sandbox.shared:
  live`](#files-both-ways-sandboxshared) in its `agbox.local.yaml`).

To let the agent read more of this machine, name the folders in
`~/.agbox/my/agbox.local.yaml` ([`sandbox.mounts`](#folders-of-this-machine-sandboxmounts)).

Its `CLAUDE.md` (for Codex, `AGENTS.md`) tells the agent about that folder;
change it as you like, and commit it. For an agent you add later, agbox writes
the missing one at the next start and stages it, so that it reaches the
sandbox.

## agbox.yaml

The settings are in five groups. An older `agbox.yaml` with the settings at
the top level is refused with what to write instead.

### agent

| Setting | Default | What it does |
| --- | --- | --- |
| `use` | required | The agents this folder may run, e.g. `[claude]`; the first starts with `agbox`, any with `agbox agent NAME`. |
| `settings` | `{}` | Settings the agent must run with, per agent, in its own format (see below). |
| `env` | `{}` | Environment variables for the agent, name: text; `agbox.local.yaml` adds or changes yours by name (see [below](#environment-variables)). |
| `self_analysis` | `true` | The agent checks its own sandbox on the first start, proposing what is missing, and after a change (see below). |
| `upgrade` | `true` | Keeps the agent's CLI at its latest version (see [below](#the-agents-version)). |

### sandbox

| Setting | Default | What it does |
| --- | --- | --- |
| `image` | empty | The base image: empty for a small Debian image, an image name (`python:3.12-slim`), a Dockerfile path (`./docker/dev/Dockerfile`), or `service:app`. |
| `install` | `[]` | Shell commands run as root while the image is built, before the agent's CLI is installed. |
| `setup` | `[]` | Shell commands that set the project up (`npm ci`), run in the clone as the agent's user before the agent starts, the first time and when what they depend on changes (see [below](#setting-the-project-up-sandboxsetup)). |
| `host_values` | `{}` | Values read on your machine at every start, usable in `install` as `$NAME`. |
| `services` | `[]` | Compose services of the folder the agent may reach by name. |
| `copy` | `[]` | Files and folders git doesn't hold, copied into the agent's clone at each start and with `agbox push`; `agbox pull` brings back what the agent changed in them, once you agree (see [isolated-workspace.md](isolated-workspace.md#files-git-doesnt-hold)); what `hidden` matches in them is left out, and a hidden entry refused. |
| `folders` | `[]` | Folders beside the clone: the sandbox's own, kept on your machine, or a folder of the project, read-only (see [below](#folders-beside-the-clone-sandboxfolders)). |
| `projects` | `[]` | Other projects this sandbox holds too, each a clone of its own at its own path with the same protections, and the compose services of each it may reach; see [projects.md](projects.md). `agbox add-project PATH` adds one. |
| `memory` | empty | `agbox.local.yaml` only: the sandbox's memory limit (`16g`, `512m`); empty: three quarters of Docker's. |
| `mounts` | `[]` | `agbox.local.yaml` only: folders of this machine the agent may read, each read-only at its own path (see [below](#folders-of-this-machine-sandboxmounts)). |

### security

| Setting | Default | What it does |
| --- | --- | --- |
| `outbound` | `strict` | `strict`: only the domains on your outbound list; `open`: the whole internet. |
| `host_ports` | `[]` | TCP ports of this machine the sandbox may reach, at `host.docker.internal` (`[5432, 6379]`): those alone; the rest of this machine and the local network stay closed. See [below](#ports-of-this-machine). |
| `api_tokens` | `{}` | Tokens for command-line tools that call an API over HTTPS (`gh`), by host: agbox's proxy adds them, the tool never holds one. See [below](#tokens-for-command-line-tools). |
| `inject` | `[]` | Secrets the proxy puts into the requests to addresses you name: a form's fields, headers, the query. For test logins with a password and a 2FA code. See [below](#secrets-in-requests-test-logins). |
| `limits` | `{}` | Sites only some HTTP methods reach (`GET` and `HEAD`), by host: for smoke tests that can't change a production site. See [below](#read-only-sites-smoke-tests). |
| `mcp_log` | `off` | `short` or `full`: log the agent's calls to remote MCP servers on this machine. See [below](#a-log-of-the-calls). |
| `mcp_log_mask` | `[]` | More parameter names whose values a `full` log masks (`[customer_id]`), besides the built-in ones. |
| `hidden` | `.env`, keys, `secrets/` | Patterns, like `.gitignore`'s: matching files and folders look empty. |
| `replace` | `{}` | A file shown, read-only, in place of the real one: `.env: .env.agbox`. |

### auth and git

`auth` names the tokens git, remote MCP servers and command-line tools may use
(see [MCP servers](#a-remote-servers-token-kept-on-your-machine) and
[tools](#tokens-for-command-line-tools)), `git.access`
says which remote uses which, and `git.identity` sets the
name and email on the agent's commits (empty: yours). See
[git-and-credentials.md](git-and-credentials.md).

### Removed settings

Settings agbox no longer has are known still, in `agbox.yaml` and
`agbox.local.yaml` alike. One that holds what is now always so, as every
`agbox.yaml` that `agbox init` wrote does, is accepted with one line at each
start, ``agbox: FILE: `KEY` is no longer needed; remove the line``:

| Setting | Accepted, with that line | Refused, with what to do instead |
| --- | --- | --- |
| `sandbox.workspace` | `isolated` | `shared`, and any other value |
| `agent.login` | `host` | `sandbox`, and any other value |
| `security.host_access` | `false` | `true` (list ports in `host_ports`) |
| `sandbox.network` | empty | a network's name (list `services`) |

Removed settings that would change what the sandbox does are refused, as
are `compose:` in `agbox.local.yaml`, an `auth` entry with `ssh:`, and
`git.access` patterns, each with what to write instead.

## The base image and install

`image: service:app` uses whatever the `app` service of the folder's compose
file uses (building it first if needed), so the sandbox has the same tools as
your dev environment. Base images must be Debian/Ubuntu (apt) or Alpine (apk)
based; agbox installs `python3` (3.7 or newer) into them for its proxy and
start-up.

Tools installed in `install` must end up somewhere every user can run them
(`/usr/local/bin`); the agent runs as an unprivileged user, not root.

`host_values` keeps the sandbox in step with your machine, e.g. to install
the same version of a tool:

```yaml
sandbox:
  host_values:
    TOOL_VERSION: some-tool --version | awk '{print $2}'
  install:
    - apt-get update && apt-get install -y --no-install-recommends pipx
    - PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install some-tool==$TOOL_VERSION
```

The commands run in `~/.config/agbox/`, not in the folder, so they can't pick
up files the agent left there.

The image rebuilds itself, and says why, when what it was built from
changed: a `host_values` result, the base image (e.g. you rebuilt your app's
dev image), or the recipe (`image`, `install`, a new agbox version). Other
settings apply at the next start without a rebuild.

## Setting the project up: sandbox.setup

`install` makes the image, before there is a clone: it is for tools.
`setup` is for what the project's own files ask for: dependencies, generated
code, a build. Commit it in `agbox.yaml`, and everyone who starts agbox here
gets a sandbox that is ready:

```yaml
sandbox:
  setup:
    - npm ci
    - ./scripts/agbox-setup.sh
```

The commands run one after the other in the sandbox, each with `sh -e` from
the project's folder, before the agent (or `agbox bash`) starts. They have
the agent's rights and limits: its user, never root, its outbound list, its
`agent.env`, hidden files hidden. They can't ask you anything. A script of the
project's is fine, though the agent can change it: it can do nothing there
that the agent couldn't do itself.

They run at the first start, and again when one of these changed since they
last finished:

- the commands, `agent.env`, the base image, `install` or a `host_values`
  result;
- a file they name, such as that script (not what it runs in turn);
- a dependency file git tracks, anywhere in the sandbox's clones:
  `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`,
  `composer.lock`, `pyproject.toml`, `requirements*.txt`, `uv.lock`,
  `poetry.lock`, `go.mod`, `Cargo.lock`, `Gemfile.lock`, `.nvmrc` and the like
  (`WATCHED` in `sandbox_project_setup.py` lists them all).

To run them again anyway, delete `.git/agbox-setup.json` in the clone
(`agbox bash`) and start again.

What they write in the clone stays; elsewhere (the home folder, `/tmp`) it is
gone at the next start. Let them write only what git ignores: a changed or new
file in the clone counts as the agent's work, and your uncommitted changes
then no longer come in.

When a command fails, or you stop it with Ctrl+C, the ones after it don't run,
the session starts all the same, and the next start tries again. After a
failure the agent is told which command it was, and where its output is
(`/tmp/agbox-setup.log` in the sandbox), so it can propose a fix; not when
`agent.self_analysis` is off or you gave the agent arguments of your own.

While another session of the folder runs, they don't run under it: they wait
for the next start without one. An SSH app's first connection waits for them,
up to 30 minutes; if the app gives up, connect again.

With `sandbox.projects`, only the main project's `setup` runs, from its
folder; for another project, write `cd ../billing && npm ci`.

## The outbound list

With `security.outbound: strict` (the default), the sandbox reaches the
internet only through a small proxy inside it, and only for domains on your
list. The list ships with what an agent usually needs: Claude
(`anthropic.com`, `claude.ai`, `claude.com`), the git hosts, GitHub downloads
and the PHP, JS and Python package registries; in a folder that uses Codex,
its API too (`chatgpt.com`, `api.openai.com`). A domain includes its
subdomains, on ports 443, 80 and 22 (git over SSH); `agbox allow
example.com:8443` adds another port. The hosts packages are published to
(`upload.pypi.org`, `test.pypi.org`, `uploads.github.com`) are refused by
default; `agbox allow` lifts that.

```console
agbox domains                    # the list in effect here, and where each entry comes from
agbox allow laravel.com          # for this folder
agbox allow --global sentry.io   # for every folder
agbox deny npmjs.org             # also takes a default off, or a subdomain of an allowed one
agbox blocked                    # what the running sandbox was refused
agbox egress-log                 # where its connections went, and how much was sent
```

Changes apply at once in running sandboxes. The list lives on your machine in
`~/.config/agbox/`, not in the folder, so neither the agent nor a commit that
you pull can widen it. When the agent hits a refused domain, the error tells
it to ask you for `agbox allow …`. In its first check it also suggests the hosts
the project needs, for you to agree to
([below](#the-agent-checks-its-own-sandbox)).

Good to know:

- **An allowed domain is still a way out**, a default one too. The list limits
  where connections go, not what they carry: an agent that follows planted
  instructions could push your code to someone else's GitHub repository with a
  token planted along with them. `agbox allow` reminds you of it; see
  [limitations.md](limitations.md).
- **Web search still works**: Claude's search runs on Anthropic's side. Opening
  a page on an unlisted site (docs, a forum) needs `agbox allow`.
- **Services** are reachable directly. Building the image
  (`install`) has the whole internet.
- **DNS answers only for services**: every other name is "not found", so a
  lookup can't carry data out; tools reach websites through the proxy.
- Claude's telemetry and error reports are switched off in the sandbox.

### What was sent where

With `outbound: strict`, the proxy logs every connection it makes on this
machine, out of the agent's reach: the time, the domain and port, and the
bytes sent and received. Never a path, a header or any content.

```console
agbox egress-log                 # totals per destination, the most sent first
agbox egress-log --last 50       # the last 50 connections (0: all)
agbox egress-log --json          # every connection, one JSON object a line
agbox egress-log --clear         # remove the log
```

`via` tells how a connection was made. `tunnel` and `http` are the agent's own,
with whatever credential it holds; `agent API`, `git`, `MCP` and `API token`
(the hosts of `security.api_tokens`) went with your tokens, to their hosts only. So a push to a remote
in `git.access` is `git`, and much sent to `github.com` in a `tunnel` is worth
a look. It shows a leak after the fact, and prevents none.

- A connection is logged when it opens, every 5 seconds while bytes pass, and
  when it closes.
- The log is in `~/.cache/agbox/egress-log/`, a file per start, readable by you
  alone, kept like [the MCP log](#a-log-of-the-calls): 30 days, 256 MiB for the
  folder and 64 MiB for a session. `agbox reset` keeps it, `agbox reset --all`
  removes it.
- If the log can't be set up, the sandbox doesn't start. If a write fails later
  (a full disk), connections go on, and `agbox egress-log` says how many lines
  are missing.

## Ports of this machine

A service you run on this machine rather than in a compose service (a
database, a dev server) is reached by listing its port:

```yaml
security:
  host_ports: [5432, 6379]
```

The agent then connects to `host.docker.internal:5432` (agbox names it on
Linux too), directly: the firewall opens those TCP ports on this machine's
addresses as the sandbox sees them (`host.docker.internal` and the
gateways) and nothing else of it; other ports, UDP, and every address of
the local network stay refused, as does the proxy, which never connects to
this machine. With `outbound: strict`, `host.docker.internal` is answered
by the sandbox's DNS and left out of the proxy (`NO_PROXY`). The service
gets whatever the agent sends it: list only ports whose services you would
let the agent use. On Docker Desktop, a port published by another container
is this machine's port too.

`security.host_access` is gone: `host_access: true` is refused with how to
list ports instead; `host_access: false` only says the line is no longer
needed (see [removed settings](#removed-settings)).

## The agent's login on your machine

The agent never holds its login: it stays on your machine, and agbox's proxy
adds it to the agent's API calls. Store it once, for every folder:

```console
agbox token setup     # runs `claude setup-token` in a throwaway container; stores the token
agbox token set       # or paste one: a token from `claude setup-token` here, or an API key
agbox token           # whether one is stored, and its kind; `agbox token clear` removes it
```

Two kinds are accepted for Claude, told apart by how they start:

| Kind | Starts with | The agent gets | The proxy sends |
| --- | --- | --- | --- |
| Subscription token (`claude setup-token`) | `sk-ant-oat` | `CLAUDE_CODE_OAUTH_TOKEN` | `Authorization: Bearer …` |
| Anthropic API key (console.anthropic.com) | `sk-ant-api` | `ANTHROPIC_API_KEY` | `x-api-key: …` |

`agbox token set` refuses anything else, since agbox couldn't tell how to
send it. It is kept in the macOS Keychain (elsewhere a file only you can
read under `~/.config/agbox`). The agent then holds a placeholder in that
kind's variable, and calls agbox's proxy in the sandbox instead of the API;
the proxy sends each call on to `api.anthropic.com`, only for the paths
Claude Code uses (`/v1/messages`, `/v1/models`), with your secret in that
kind's header, and drops any `Authorization`, `x-api-key` or
`Proxy-Authorization` header the agent sent. The agent can use your
subscription or key while it runs, but can't take it with it. Without a
stored token, or with one of no known kind, a start stops before anything
is built, saying how to get one.
With an API key, Claude Code may ask once whether to use the key it finds
in its environment: say yes, it is agbox's placeholder.

`agbox token setup` needs no Claude on your machine: it runs
`claude setup-token` in a container of agbox's own sign-in image
(`agbox/agbox-token-setup-claude`: agbox's default base, `debian:bookworm-slim`,
with its base tools and Claude Code alone; built first when it is missing or
out of date), removed when it ends. No folder's `sandbox.image`, Dockerfile,
`sandbox.install` or host values go into it, so nothing a project adds runs
while the token is printed, and it works in any folder.
Nothing of your machine is mounted (no folder, none of agbox's state), it
runs as the image's unprivileged user with no capabilities, and past the
image's entrypoint, so without its firewall and proxy: it reaches what
Docker's default network reaches. Sign in with the link it shows; agbox
takes the token from what it prints, shows it hidden, and stores it.

`agent.login` is gone: `login: sandbox` is refused with how to store a token
instead; `login: host` only says the line is no longer needed (see
[removed settings](#removed-settings)). A login the
agent kept in the sandbox from before (`~/.claude/.credentials.json`) is
named at each start until you remove it.

### Codex

```console
agbox token setup codex     # sign in to ChatGPT in a throwaway container; stores the login
agbox token set codex       # or paste an OpenAI API key (sk-…)
```

`agbox token setup codex` runs `codex login --device-auth`: open the link it
shows and type the code. ChatGPT may first want device code sign-in allowed
in its security settings. This sign-in is agbox's own, beside the one your
Codex may have here: each renewal of a ChatGPT login replaces it, so two
programs sharing one would sign each other out. agbox takes the login file
from the container, without printing it, and removes the container.

A ChatGPT login has to be renewed before it ends. Only your machine does it:
at a start, and during a session, whose proxy then gets the new access token.
The part that renews it never enters the sandbox. If OpenAI no longer takes
the login, the start stops and says to sign in again.

In the sandbox Codex gets a login file with your account's id, your user id
and your plan, and no secret; it is read-only, so signing in there doesn't
work. Codex insists on calling its real addresses, so agbox's proxy opens its
connections to `chatgpt.com` (with an API key, to `api.openai.com`), with a
certificate made at each start that only this sandbox trusts. It adds the
login to the calls Codex's own work needs and refuses every other: a ChatGPT
login opens the whole account, and your conversations, files, connected apps,
plugins and Codex cloud tasks stay out of the agent's reach. That works with
`outbound: open` too, where the sandbox's other HTTPS connections then pass
through the proxy unopened.

`agent.settings.codex` holds the keys of Codex's `config.toml`, written to
`/etc/codex/managed_config.toml`. agbox sets there that Codex's own command
sandbox is off (agbox is the sandbox), and its telemetry, update check, apps
and plugins too. Its background server doesn't start by itself either: it runs
from a copy of Codex in `~/.codex`, which an upgrade of the image's Codex
leaves at the old version. `codex agents` still starts it, from that copy
(its desktop app starts the image's own, see [ssh-apps.md](ssh-apps.md#codexs-app));
agbox turns the copy's own updates off, in `requirements.toml` beside that
file. `agent.env` reaches the commands Codex runs
(`shell_environment_policy.set`) and the MCP servers `agent.mcp` starts, not
Codex itself.

Its [MCP servers](#mcp-servers) are listed as Claude's are. Codex calls skills
with `$`, not `/`: where this page says `/agbox-setup`, type `$agbox-setup`.

## The agent's own settings

`agent.settings` become the agent's managed settings (for Claude:
`/etc/claude-code/managed-settings.json`), written by agbox outside the folder
at each start and mounted read-only. They win over the folder's own settings,
such as a committed `.claude/settings.json`, and the agent can read them but
not change them. agbox's only default is turning off Claude's own command
sandbox, since agbox already is the sandbox; permission prompts stay on
unless you set otherwise.

```yaml
agent:
  settings:
    claude:
      model: opus
      permissions:
        deny: ["Bash(git push:*)"]   # never push
```

## MCP servers

`agent.mcp` gives an agent its MCP servers, each under a name, as the entries
of a `.mcp.json`, whichever the agent (`command`, `args`,
`env` and optionally `type: stdio` for a server started in the sandbox;
`type` (`http`, or `sse` for Claude alone), `url`, `headers`, `headersHelper` for a remote
one). A server's name is letters, digits, `-` and `_`. Any other key is refused, as is a value that isn't text: quote a
number or a date in `env` or `headers`. agbox writes them as the agent's managed MCP servers (for
Claude: `/etc/claude-code/managed-mcp.json`; for Codex, in its own format:
`/etc/codex/managed_config.toml`, and the list of those it may start in
`requirements.toml` there), outside the folder at each
start and mounted read-only beside the managed settings.

```yaml
agent:
  mcp:
    claude:
      docs: {type: http, url: "https://docs.example.com/mcp"}
      browser: {command: npx, args: ["@playwright/mcp@latest"]}
    codex:
      docs: {type: http, url: "https://docs.example.com/mcp"}
```

Once an agent is listed under `agent.mcp`, these are its only servers: Claude
ignores the folder's `.mcp.json`, your user-level servers and any the agent
adds with `claude mcp add`, and the agent can't change the list. `claude: {}`
leaves it with none; a bare `claude:` is refused, so that a list whose
entries are all commented out doesn't do that unnoticed. Without `agent.mcp`, nothing changes: a committed
`.mcp.json` works as before, and the agent can edit it like any file in the
folder.

It is the same for Codex, with the folder's `.codex/config.toml` and
`codex mcp add`. Three things differ there. A server of `.codex/config.toml`
with the same name as one of yours adds to it the keys yours leaves out, and
Codex doesn't start when the two don't fit together (one a `command`, the
other a `url`): give yours another name. Codex starts a `command` with few of
its own variables: agbox passes on the proxy's, those of
`security.api_tokens` and `agent.env`; give any other in the entry's `env`.
And `${NAME}` in an entry is not filled in.

`agbox.local.yaml` can list your own servers under the same key. They are
matched by name: yours is added, or replaces the shared one of the same name,
and `NAME: null` switches a shared one off for you; `claude: {}` there takes
none away.

```yaml
# agbox.local.yaml
agent:
  mcp:
    claude:
      notes: {command: notes-mcp}
      browser: null
```

What a server needs is up to you to give the sandbox: its command in the
image (`sandbox.install`, e.g. Node.js for `npx`) and, with
`outbound: strict`, its domains (`agbox allow DOMAIN`); package registries
such as npm's are on the list from the start. The agent can read every
entry, `headers` and `env` included, so put no token or password in one; a
remote server's token goes in `auth` instead (below). A login in the browser
(OAuth) isn't supported yet.

### A remote server's token, kept on your machine

`auth:` on a remote server's entry (`type: http`) names a token of
`auth` that agbox's proxy adds to the server's calls, as it does the agent's
own login. The token is stored on your machine (`agbox
auth set NAME`; the Keychain, elsewhere ~/.config/agbox), or read from
1Password at each start (`token: "op://vault/item/field"`, see
[git-and-credentials.md](git-and-credentials.md)), and never enters the
sandbox:

```yaml
# agbox.local.yaml
auth:
  atlassian:
    token: stored
agent:
  mcp:
    claude:
      atlassian:
        type: http
        url: "https://mcp.atlassian.com/v1/mcp"
        auth: atlassian                  # the stored user:token, as Basic
        # or: auth: {name: atlassian, send: bearer}   the token alone
```

- The agent gets the entry with its URL through the proxy
  (`http://127.0.0.1:3131/mcp.atlassian.com/v1/mcp`) and no token; the proxy
  sends each call on to the real URL over HTTPS with the token.
- The URL must be `https://` on a host name, without a port; the entry takes
  no `headersHelper` and no `Authorization` header of its own. A `type: sse`
  server can't take `auth`: its message endpoint can't go through the proxy.
- A host gets one token, sent one way, whichever of an agent's servers use
  it; only GET, POST and DELETE (MCP's HTTP calls) pass, and any host none of
  them names is refused. Each agent gets the tokens of its own servers alone.
- A shared server switched off in `agbox.local.yaml` (`NAME: null`) asks for
  no token, so a teammate without that credential can still start.
- `agbox init`, starting over, keeps your servers and the `auth` entries they
  use.
- With `outbound: strict` the host must also be on the outbound list
  (`agbox allow mcp.atlassian.com`), or the sandbox doesn't start.

The agent can call the server through the proxy's port while the sandbox
runs, but can never read the token or take it elsewhere. Give the token the
least it needs. A server started in the sandbox (`command:`) that calls an API
itself can't get a token this way: what it has in `env` the agent can read. If
it honours `HTTPS_PROXY`, give its API's host a token as
[a command-line tool's](#tokens-for-command-line-tools).

### Tokens for command-line tools

`security.api_tokens` lets `gh`, `glab`, `curl` or a script call an API with
your token without ever holding it. For GitHub's `gh`:

```yaml
# agbox.local.yaml
auth:
  github:
    token: stored                    # `agbox auth set github`, or an op:// reference
security:
  api_tokens:
    api.github.com: {auth: github}
```

An existing personal access token works, and so does the one `git.access`
already uses: name the same `auth` entry. `gh` itself isn't in the default
image: install it with `sandbox.install`.

| Key | Default | What it does |
| --- | --- | --- |
| `auth` | required | The token, by its name in `auth`. |
| `send` | `bearer` | `bearer`: the token alone; `basic`: the stored `user:token`. |
| `header` | | Instead of `send`: the header the token goes in by itself (`PRIVATE-TOKEN`). |
| `methods` | all | Of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`; another gets a 405. |
| `paths` | all | Only requests below these get the token (`/repos/me/app`); the others go on without it. |
| `env` | `GH_TOKEN` for `api.github.com` | Variables that hold a placeholder, for a tool that wants a token to be set (`[GITLAB_TOKEN]`). |

Another example, read-only and for one project:

```yaml
    gitlab.com:
      auth: gitlab
      header: PRIVATE-TOKEN
      methods: [GET, HEAD]
      paths: [/api/v4/projects/1234]
      env: [GITLAB_TOKEN]
```

**How it works.** The proxy ends the HTTPS connections to these hosts, and to
no other, adds the token and sends each request on over HTTPS of its own, with
the server's certificate checked. The tool sees a certificate made at that
start, which only this sandbox trusts; the authority that signed it can sign
nothing else (its key is deleted at once).

**Give the token little.** The agent can't read it, but it can do all the
token can while the sandbox runs, on every repository it covers. `methods`
and `paths` narrow a REST API; they don't narrow GraphQL, where everything
is a `POST` to `/graphql`, and `gh` uses it for much. A fine-grained token
for this repository is the real limit.

**Good to know**:

- It needs `outbound: strict` and the host on the outbound list
  (`api.github.com` is, with `github.com`), or the sandbox doesn't start.
- A host is one exact name, on port 443. The agent's own API and the host of
  a remote MCP server in `agent.mcp` are refused; that server takes `auth:`.
- Git's requests never get this token: that is
  [`git.access`](git-and-credentials.md)'s to give. But an API can change a
  repository too (merge a pull request, write a file).
- `gh` can't tell the repository from a remote agbox sends through its git
  port, so `GH_REPO` is set when the folder has one GitHub repository; with
  several, use `gh -R OWNER/REPO`. `gh pr create` then wants the branch pushed
  and named: `--head BRANCH`.
- A download that redirects to another host (release files, logs) needs that
  host allowed, and gets no token. Uploading release files goes to
  `uploads.github.com`, which is denied by default.
- Cookies are dropped both ways: a session's would be a credential of its own.
- A tool must use `HTTPS_PROXY` and HTTP/1.1 and trust the system's
  certificates; agbox also sets `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and
  `NODE_EXTRA_CA_CERTS`. Java, and a tool with certificates built in or pinned,
  won't work with these hosts; neither will gRPC.
- In an added project's `agbox.yaml` it is not used: the main one's counts.

### Secrets in requests: test logins

`security.inject` lets a script log in to a website, or call any API, with
secrets it never holds: it sends a placeholder, and agbox's proxy puts the
secret in its place on the way. For a browser test that logs in with a
password and a 2FA code:

```yaml
# agbox.local.yaml
auth:
  staff-password:
    token: "op://Dev/Staff login/password"      # or stored: `agbox auth set`
  staff-2fa:
    token: "op://Dev/Staff login/one-time password"
security:
  inject:
    - url: https://login.example.com/realms/dev/login-actions/authenticate
      fields:
        password: "{staff-password}"
        otp: "{staff-2fa}"
```

In the sandbox, `AGBOX_SECRET_STAFF_PASSWORD` and `AGBOX_SECRET_STAFF_2FA`
hold the placeholders: the script types those. A name's `-` is `_` there.

| Key | What it does |
| --- | --- |
| `url` | Required: one `https` address on port 443, without what follows `?`. |
| `fields` | Fields of a form or a JSON body (nested keys: `user.password`), by the `name` the page's form gives them. |
| `query` | Parameters after `?`. Servers often log those: only for a site that takes nothing else. |
| `headers` | Headers set on every request at or below the address (`"Bearer {key}"`), whether the script sends them or not. |
| `methods` | Only these, of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`; all by default. |

`"{name}"` is an entry of `auth`, always in quotes; a field takes a list of
them too. The placeholder is `agbox:secret:NAME`. `fields` and `query` are
swapped only at exactly that address, and only where the whole value is the
placeholder. Anywhere else the placeholder stays one, so it can't be posted
to a page the agent reads the secret back from.

**2FA codes.** A secret that is an `otpauth://totp/…` link goes in as its
current code. For a bare one (letters and digits), add `kind: totp` to its
`auth` entry. Its placeholder is `000000`, as login pages take only digits.
Each code works once on many sites: log in once and share the session.

**New users.** A field that takes `"{created}"` gets a password made for it, so
an agent can register as many test users as it needs and log in as each:

```yaml
auth:
  master:                                       # optional, see below
    token: "op://Dev/agbox master/password"
security:
  inject:
    - url: https://staging.example.com/register
      fields: {password: "{created}", password_confirm: "{created}"}
    - url: https://staging.example.com/login
      fields: {password: ["{staff-password}", "{created}"]}   # either kind
```

The script sends `agbox:secret:NAME`, with a name of its own choice for each
user (up to 64 letters, digits, `.`, `_`, `-`). The proxy calculates the
password from the master secret and that name, so the same name logs in again,
whenever that is, and no password is stored. A name such as `Anna7` lets the
placeholder itself pass a page's own rules (a capital, a digit, a sign); the
password has all of them and 20 characters. `agbox auth show Anna7`, on your
machine, prints it.

- The master is the entry `master` of `auth`: a long random text (20
  characters at least). Without one agbox makes one at the first start and
  keeps it on this machine. Another master makes other passwords: the users
  registered before can't log in.
- A name that `auth` has is never made a password for; any other is, a
  mistyped one too. The answer's `X-Agbox-Created` header says how many were.
- The same name has the same password on every site: use other names for a
  site you don't trust.

**Finding the address and the fields.** Log in once in your own browser with
its developer tools open: the request in the Network tab shows both. The
answer to a request at a rule's address has a header `X-Agbox-Swapped` with
the number of secrets put in; `0` means a field's name or its value is not
what the rule says.

**In a browser.** Chromium takes the proxy from Playwright, not from the
environment: `proxy: {server: process.env.HTTPS_PROXY}`. agbox adds the
certificate the proxy shows to Chromium's own store at each start; Firefox
keeps one per profile, which it doesn't reach.

**Use an account made for tests.** The agent can't read the password, but the
browser gets the session, and with it the agent can do all that account can,
on a real site for real: give it few rights and a password of its own.

**Good to know**:

- It needs `outbound: strict` and the host on the outbound list, or the
  sandbox doesn't start. A host is in `inject` or in `api_tokens`, not both.
- The proxy reads every request to these hosts, and stars out a secret the
  site sends back (`***`), as it is or as a page, a URL or JSON writes it;
  not one changed otherwise, one of under 6 characters, nor a 2FA code. Of
  the passwords it made, the last 200 since the start.
- `Range` headers don't pass to these hosts, nor, at a rule's address, those
  that name another address or method (`X-HTTP-Method-Override`).
- Cookies pass, but for requests a rule sets a header on: those go with the
  rule's credential alone.
- A secret is one line of letters without accents, digits, signs and spaces.
- WebSockets don't work on these hosts, and a login page that encrypts the
  password in the browser sends no placeholder to swap.

#### A mailbox

A test that waits for a mail (a sign-in link, a code) can read it without the
mailbox's password. The address is `imaps://HOST`, and the fields are the
login's, `password` and, when it is a secret too, `user`:

```yaml
auth:
  test-mail:
    token: "op://Dev/Gmail app password/password"
security:
  inject:
    - url: imaps://imap.gmail.com
      fields: {password: "{test-mail}"}
  limits:
    "imaps://imap.gmail.com": {paths: [agent-tests]}
```

The script connects to the host as always, on port 993, through the proxy in
`HTTPS_PROXY` (with ImapFlow: `proxy: process.env.HTTPS_PROXY`), and logs in
with the value of `AGBOX_SECRET_TEST_MAIL`. Allow the host with its port:
`agbox allow imap.gmail.com:993`.

- **Reading alone.** A mailbox is never changed, limit or not: mails are
  searched and fetched, folders are opened read-only, and everything else
  (moving, deleting, flags, drafts) is refused. Nothing can be sent.
- **`paths` are the folders it opens**, by their exact names; the names of the
  others aren't shown. Without them the agent can read the whole mailbox, and
  with it every mail that resets a password or signs in somewhere. Have a
  filter put the tests' mails in a folder, or use a mailbox made for tests.
- **`methods`** is `[SEARCH, FETCH]`, or one of them.
- Only the placeholder logs in there, with `LOGIN`, whatever else the client
  could use. `IDLE` isn't offered: ask again every few seconds. What is
  searched for is plain ASCII.
- Google shows an app password in four groups: store it without the spaces.

### Read-only sites: smoke tests

`security.limits` names sites that only some HTTP methods reach. agbox's proxy
refuses every other request with a 405 before it leaves the sandbox, whatever
makes it: a browser, `curl`, a script. To let an agent smoke-test a
production site, logged in, without being able to change it:

```yaml
security:
  limits:
    www.example.com: {methods: [GET, HEAD]}
    login.example.com: {allow: ["POST /realms/prod/protocol/openid-connect/token"]}
  inject:
    - url: https://login.example.com/realms/prod/login-actions/authenticate
      fields: {password: "{smoke-password}", otp: "{smoke-2fa}"}
```

| Key | Default | What it does |
| --- | --- | --- |
| `methods` | `[GET, HEAD]` | The methods that go through. `OPTIONS` always does: browsers ask with it before some requests. |
| `paths` | the whole site | Only these paths are reached with `methods`. List what the pages load too (`/assets/**`). |
| `allow` | | Exceptions, each a method and a path; they count beside `paths`. |

Paths are compared whole, without what follows `?`, capitals and a last `/`
included:

| Path | Is |
| --- | --- |
| `/orders/new` | that one |
| `/orders/*/preview` | `*` is one part: `/orders/5/preview`, not `/orders/5/6/preview` |
| `/shop/**` | everything below `/shop/`, not `/shop` itself |
| `~/orders/[0-9]+` | after `~`, a regular expression for the whole path; `.` is any character and `.*` goes past a `/` |

```yaml
    www.example.com:
      paths: ["/shop/**", "/assets/**"]
      allow: ["POST /shop/orders/*/preview", "POST ~/shop/orders/[0-9]+/check"]
```

With `*`, `**` and `~`, a path that a server could read as another one (`..`,
a backslash, an escaped `%`) is refused.

The address of a [`security.inject`](#secrets-in-requests-test-logins) rule
with `fields` is allowed for its `methods` (`POST` without any), so a login
needs no exception; what a site sends after it, such as the token request
above, does. The refusal's text says that agbox refused the request and the
site never got it. `agbox.local.yaml`'s entry for a host wins over
`agbox.yaml`'s.

**Nothing goes round it**: plain `http://` requests are held to the same
methods, the host's other ports are refused, and so are its subdomains without
an entry of their own (one that `inject` or `api_tokens` names stops the start
until it has one). A start warns when a listed domain above the host leaves
its other subdomains unlimited.

**Good to know**:

- Pages send `POST`s of their own (search, analytics, GraphQL): what depends
  on them fails, and that isn't the site's fault.
- A `GET` can change something too, on a site that lets it (`/logout`,
  `/delete?id=5`): use an account with few rights.
- It keeps the site from being changed, not data from leaving: a `GET` can
  carry some in its address.
- Another host's requests aren't limited: give the site's API its own entry,
  or keep it off the outbound list. A git remote's pushes with a token of
  `git.access` go on as that setting says.
- It needs `outbound: strict`. The proxy reads the requests to these hosts, so
  what [a browser needs](#secrets-in-requests-test-logins) applies here too,
  and WebSockets don't work. A host can't be in `api_tokens` too: give its
  token in `headers` of a `security.inject` rule.

### A log of the calls

`security.mcp_log` logs the agent's calls to its remote MCP servers. agbox's
proxy writes the log, on your machine, where the agent can neither read nor
change it:

```yaml
security:
  mcp_log: full                  # off (the default), short or full
  mcp_log_mask: [customer_id]    # more names to mask, for full
```

- `short`: when, the server, the method and tool, the HTTP status, whether
  the call failed, how long it took and the sizes. No arguments or results.
- `full`: the arguments and results too, with what looks like a secret
  masked as `***` first.

```console
agbox mcp-log                    # the last 50 calls, in every session here
agbox mcp-log --server jira --last 0   # all calls to one server
agbox mcp-log --json             # as logged, one JSON object a line
agbox mcp-log --clear            # remove the log
```

**What `full` masks**, at any depth, also in JSON inside a text:

- the whole value under a name that holds `password`, `passwd`,
  `passphrase`, `secret`, `apikey`, `accesskey`, `privatekey`, `credential`,
  `authorization` or `cookie`, whatever its case, `_` and `-`
  (`X-API-Key`), or a name of yours in `mcp_log_mask`;
- the whole value under a name with the word `token`, `auth`, `pwd`, `pin`,
  `otp` or `session` in it (`access_token`, `accessToken`, but not
  `max_tokens` or `author`);
- the same names in a text (`password=…`, `Cookie: …`);
- the tokens `auth:` gives, and the values of `headers` and `env` in
  `agent.mcp`, wherever they appear (short ordinary ones, such as `info`,
  excepted);
- known formats: GitHub, GitLab, Slack, AWS and Anthropic keys, JWTs,
  `Bearer …`, private keys, `user:password@` in a URL.

You can add names but not take a built-in one off. This is best effort: a
secret in plain words, or under a name that doesn't say so, stays. **Treat a
`full` log as secret.** Headers and URLs are never logged.

**What is logged**: servers with `type: http` and an `https://` URL on a host
name without a port, with `auth:` or not. Their calls go through the proxy's
port (`http://127.0.0.1:3131/NAME/PATH`), which passes each server's own URL
only. The others are not, and each start names them: a server started in the
sandbox (`command:`), a `type: sse` one, and one of a compose service. Without
`agent.mcp` for the agent, nothing is (a `.mcp.json` or `.codex/config.toml`
is the agent's to change).

**Good to know**:

- An entry is written once the call is over, so logging never holds one up.
  A request or reply over 1 MiB, or that isn't MCP's JSON, is logged by its
  size alone; longer contents than 32 KiB are cut, once masked.
- The log is in `~/.cache/agbox/mcp-log/`, a file per start, readable by you
  alone. A start removes those older than 30 days, and the oldest past
  256 MiB. `agbox reset` keeps them, `agbox reset --all` removes them.
- A session's log holds no more contents past 48 MiB, and ends at 64 MiB,
  saying so.
- If the log can't be set up, the sandbox doesn't start. If a write fails
  later (a full disk), the calls go on, and the next entry says how many are
  missing.

## The agent's version

The agent's CLI is part of the sandbox image. At a start, agbox asks for its
latest version (for Claude Code, `downloads.claude.ai`, where its installer
looks; for Codex, npm's registry) at most once a day for all your folders together, and rebuilds the
folder's image when it has another. Your `sandbox.install` steps come before
the agent in the image, so they don't run again. When the version can't be
asked for, or the rebuild fails, the start says so and goes on with the
version the image has. Sandboxes already running keep theirs.

`agent.upgrade: false` keeps the version the image has, until you run
`agbox upgrade`: it asks at once and rebuilds this folder's image, whatever
the setting. A first build, and one after `agbox reset`, takes the latest.

## Hidden and replaced files

`security.hidden` patterns work like `.gitignore`'s: without `/` a pattern
matches at any depth, with `/` from the folder, and a trailing `/` matches
folders only. They are matched against the files of the commit the agent's
clone checks out (and `sandbox.copy` entries, which leave matches out), with
letter case counting. Installed code (`node_modules`, `vendor`, Python and
conda environments) is not searched; list one (`.venv/`) to hide it whole.
[how-it-works.md](how-it-works.md) says how hiding works.

`security.replace` wins over `hidden` for the same path, so keep `.env` in
`hidden` as the fallback. Prefer it to the same values in `agent.env`: real
environment variables beat what frameworks load from files, so a test run
could pick up your development database instead of the test one.

## The agent checks its own sandbox

On a folder's first start, the agent begins with `/agbox-self-analysis`, a
skill agbox puts in the sandbox: it checks that the tools, versions, domains,
services and files the project needs are there, and proposes what is
missing. It can't change the settings itself: it writes a proposal, and
tells you to type `/exit`. agbox then shows it on your machine and asks:

```
agbox: the agent proposes 2 changes to its sandbox
  One at a time; a no to any stops, and changes nothing.

── 1 of 2 ─────────────────────────────────────────────────────────

  Run a command as root while the image is built
  sandbox.install in /path/to/project/agbox.yaml

    + apt-get update && apt-get install -y php8.3-cli

  Why      composer.json requires PHP ^8.3; the image has no PHP

  Agree? [y/n] y
  ✔ agreed

── 2 of 2 ─────────────────────────────────────────────────────────

  Let the sandbox connect to a domain, with its subdomains
  this folder's outbound list, on this machine; applies at once

    + repo.packagist.org

  Why      composer install downloads packages from there
  Careful  it can receive anything the agent can read

  Agree, and apply all of them and rebuild the sandbox? [y/n]
```

Each change needs its own `y`; Enter alone asks again. The first `n` stops:
nothing is applied, and the proposal is dropped. What a change adds is green,
what it replaces red (no colour with `NO_COLOR` set). `↪` marks a line that
was too long for the terminal. Settings and build files that changed since you
approved them are gone through the same way, each changed place by itself.

With strict outbound, the agent also looks for the hosts the work will need
before one is refused: package registries, the project's home page, the
documentation and API references it points to, the APIs its code calls. Those
you agree to go on this folder's [outbound list](#the-outbound-list), on your
machine, never into `agbox.yaml`: a commit could widen it there.

Once you agreed to all, agbox adds the settings to `agbox.yaml` itself (keeping
your comments, each line with its reason as a comment), allows the domains,
rebuilds the sandbox and starts the agent again, going on with its last conversation, to
check the result (in a new one if there is none to go on with); it can
propose again what still fails, up to three rounds in one run.
`agbox resume` does the same. If the sandbox won't start with the change, `agbox.yaml` goes back as it was and the agent is
told so; the error stays in your terminal (it can quote files the agent may
not see), and the agent asks you for it. On a no, nothing changes. A
proposal holds only additions to `sandbox.install`, `sandbox.setup` and
`sandbox.services`, a
new `sandbox.image` (an image by name, or a Dockerfile in the folder), and
domains:
anything else (`host_values`, `security`, `auth`, `git`, `agbox.local.yaml`)
is refused whole (but for [the setup you leave to the
agent](#letting-the-agent-set-it-up)), and what is already there is left out. A proposal left
when there was no terminal is asked about at the next start; on a yes, that
start goes on with the last conversation too. When you start the agent with
arguments of your own, agbox applies the proposal but doesn't start the
agent again.

Later, whenever something the work needs is missing, type `/agbox-setup`
(with what fails, such as `/agbox-setup php is missing`) in the agent: it
finds the cause and proposes the fix the same way. Only you start it; the
agent never runs it on its own.

To see whether the sandbox really holds, type `/agbox-security-check` (or
`/agbox-security-check network`, `… secrets` for one area). The agent tries,
from the inside, the ways out an agent would look for: capabilities and
sudo, the Docker socket, mounts beyond the clone, the read-only rules file,
the proxy's tokens, the firewall, connections past the proxy and
to your machine. It also lists the secrets still readable in the sandbox:
unhidden `.env` and key files, API keys and private keys in files, git history
and environment variables, its own login, MCP servers' settings and any SSH
agent. It reports each secret by its place and kind, never its
value, and says what to hide or rotate. It only looks: it writes nothing but
in `/tmp`, uses nothing it finds, and tries no exploit, so it can't tell
you about kernel or container runtime vulnerabilities. Only you start it.

After you change `agbox.yaml` or `agbox.local.yaml` yourself, the next start
runs the self-analysis again, told which settings changed; it then only
reports. `agent.self_analysis: false` turns the automatic runs off. They
never run when you start the agent with arguments of your own
(`agbox agent -- …`); `agbox resume` runs one only to check a proposal you
accepted.

## agbox.local.yaml: your own settings, and this machine's

`agbox.local.yaml`, next to `agbox.yaml`, is yours: keep it out of git
(`agbox init` offers the `.gitignore` line). It holds, in `agbox.yaml`'s
format:

- your own settings: `agent.mcp`, `agent.env`, `auth` and `git`
  (`identity`, `access`). They win over `agbox.yaml`'s one by one: an MCP
  server, a variable or a credential by its name, a remote's credential by
  the remote, each of `git.identity`'s fields. So a shared `agbox.yaml` can
  say `origin: deploy` in `git.access` while each of you says in
  `agbox.local.yaml` which token `deploy` is;
- this machine's settings, which only it holds: `sandbox.memory`,
  `sandbox.mounts` and `sandbox.shared`.

Any other agbox setting is refused there: it belongs in `agbox.yaml`. With
global settings, it is `~/.config/agbox/agbox.local.yaml`. Like
`agbox.yaml`, it is used only as you approved it.

```yaml
auth:
  deploy:
    token: stored
git:
  access:
    origin: deploy
agent:
  env:
    APP_ENV: testing
sandbox:
  memory: 16g              # more than three quarters of Docker's memory
  mounts:
    - ~/Projects/shared-lib
```

agbox writes the sandbox's Docker Compose file itself; no setting passes
Docker Compose through. `compose:` is gone: a file with one (or with
compose's `services:` at its top, from before `compose:`) is refused with
what of it maps where: `environment` to `agent.env`, `mem_limit` to
`sandbox.memory`, read-only bind volumes at their own path to
`sandbox.mounts`. Anything else (ports, `privileged`, other volumes,
networks, ...) is no longer supported. `agbox init` in the folder rewrites
the file for you: it shows each part and where it went or that it was
left out, and the next start asks you to approve the result.

### Environment variables

`agent.env` gives the agent variables, `NAME: text` (quote a number,
`true` or a date). Both files may hold it; yours win by name. They go into
the agent's managed settings (for Claude, the `env` of
`/etc/claude-code/managed-settings.json`), not the container's environment:
the agent, the commands it runs and `sandbox.setup`'s get them; the
sandbox's own set-up, which runs as root, and its proxy never do. An agent with no such settings can't be
given `agent.env`. The agent can read every one: put no token or password in
one. Refused, in any letter case: what agbox sets in the sandbox and what
would steer its proxy, git, ssh, the agent's login or how programs load
their code: names starting with `AGBOX`, `ANTHROPIC_`, `CLAUDE_`, `CODEX_`, `GIT_`,
`SSH_`, `LD_`, `PYTHON`, `XDG_`, `SSL_`, `XTABLES_`, `IPTABLES_`,
`OPENSSL_`, `PERL5`, `RUBY`, `GEM_` or `BASH_FUNC_`; `HTTP_PROXY`,
`HTTPS_PROXY`, `NO_PROXY`, `ALL_PROXY`, `FTP_PROXY`; `PATH`, `HOME`,
`USER`, `SHELL`, `ENV`, `BASH_ENV`, `BASHOPTS`, `SHELLOPTS`, `PS4`, `IFS`,
`GCONV_PATH`, `LOCPATH`, `NODE_OPTIONS`, `NODE_PATH`; the terminal's
(`TERM`, `TERM_PROGRAM`, `COLORTERM`, ...); and the agent's own (for
Claude: `DISABLE_AUTOUPDATER`). The commit
identity is `git.identity`.

### Folders of this machine: sandbox.mounts

Each entry is an absolute path (`~` is your home) of a folder or file that
exists, mounted read-only at the same path in the sandbox: a shared library
your project builds against, say. Refused:

- a link, or a path with a link above it: name the folder it points to;
  `.` and `..` in the path;
- your home folder itself and any folder holding it (`/`, `/Users`), and
  inside your home: `~/.ssh`, `~/.config`, `~/.aws`, `~/.gnupg`,
  `~/.docker`, `~/.kube`, `~/Library`, and the Docker VMs' `~/.colima`,
  `~/.orbstack`, `~/.rd`, `~/.lima`, with what is below each;
- system folders and what is below them: `/bin`, `/boot`, `/dev`, `/etc`,
  `/lib*`, `/private`, `/proc`, `/root`, `/run`, `/sbin`, `/sys`, `/tmp`,
  `/usr`, `/var`, `/System`, `/Library`, `/cores`;
- a socket (Docker's, any `*.sock` of a container engine), agbox's own
  folders (`~/.config/agbox`, `~/.cache/agbox`, `~/.local/share/agbox`)
  and the folder of a `unix://` `DOCKER_HOST`, or a folder holding one of
  them; and what holds or is inside the sandbox's own `/home/agent` or
  `/opt/agbox`;
- a folder the sandbox clones (the main one, an added project), a folder
  inside one, or one holding one: add a repository with `sandbox.projects`.

Paths compare by where they really are (links resolved) and with letter
case ignored, as macOS's disk ignores it: `~/.SSH` and `/USERS/me` are
refused as `~/.ssh` and `/Users/me` are, on every disk.

`hidden` doesn't apply in a mount: everything in it is readable by the
agent. A change to the list, like any change to the file, is shown and
approved before the next start.

### Folders beside the clone: sandbox.folders

In `agbox.yaml`, for the main project:

```yaml
sandbox:
  folders:
    - at: .cache            # the sandbox's own, writable
    - at: /mnt/reports      # a folder of the project, read-only
      from: build/reports
```

**Without `from`**, agbox makes the folder in its data on your machine and
mounts it at `at` in the clone: for what a tool stores in the project and git
ignores, so that it outlives the clone. It never comes into your project;
`agbox folders` says where it is, and `agbox folders AT` prints that path
alone. Refused: a path outside the project, in `.git` or `.agbox`, one of
agbox's own files, one `hidden` matches, one that overlaps another entry,
`sandbox.copy`, `security.replace` or the shared folder; and, at the start,
one where git holds files, which the mount would cover.

`agbox reset --all` asks about these folders apart, as they may hold the only
copy; with `--yes` they stay, unless you add `--delete-folders`.

**With `from`**, the agent reads that folder of the project as it is on your
machine, files git ignores included, at `/mnt/NAME`. It can't write there. The
approval says so. Refused at the start: a link, a git directory or a socket
in it, and anything `hidden` or `replace` keeps from the agent. One that isn't
on your machine is named and left out, and the sandbox starts.

Changes here are shown and approved before the next start, like any other.
agbox never reads or runs what is in either kind.

### Files both ways: sandbox.shared

Every project has a folder to exchange files with the agent in without git:
`.agbox/shared` (`files` in [`agbox my`](#a-sandbox-for-no-project-agbox-my)).
agbox makes it at the start, on both sides; `agbox init` adds it to
`.gitignore`, and until then git leaves it out through `.git/info/exclude`.
When its files cross is yours to set, in `agbox.local.yaml`:

```yaml
sandbox:
  shared: live    # manual without it
```

- `manual`: yours go in at each start and with `agbox push`; the agent's come
  out with `agbox pull`, which lists them for you to choose.
- `live`: while a session runs in your terminal, both sides' files cross
  within seconds, and the agent's are stored **without asking**. Open them
  as you would a download, never by a program that runs what it opens.

[How they cross](isolated-workspace.md#the-shared-folder) and
[what live gives up](limitations.md). To only let the agent read a folder of
yours, `sandbox.mounts` is enough.

## Your project's scripts

Inside the sandbox, `AGBOX=1` is set, so a project's own scripts can work
both there and on your machine. [AGBOX.md](AGBOX.md) is a short page for your
project that says what is different inside and how to write utilities that
work in both places. Copy it into your project and point your agent to it:
`@AGBOX.md` in `CLAUDE.md`, or a line in `AGENTS.md`.
