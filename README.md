# agentic-sandboxes

*Keep your coding agent contained.*

`agentic-sandboxes` (command: `agbox`) runs a coding agent in a Docker sandbox
that sees one folder and nothing else of your machine: not your home folder,
not your SSH keys, not the secrets inside the folder itself. It works for any
folder (a software project, a pile of notes, a download you don't trust) and
fits next to an existing Docker Compose setup when there is one.

Today it supports **Claude Code**; it is built so other agents can follow.

```console
agbox init             # set up this folder: asks a few questions (--yes: defaults)
agbox init --global    # or once, for every folder without its own setup
agbox                  # start the agent here (same as `agbox agent`)
agbox agent -- --resume            # arguments after -- go to the agent
agbox bash             # a shell in the running sandbox (or a new one); --new forces a new one
agbox approve          # accept changed sandbox settings (and new git hooks/settings, and what the image is built from) after reviewing them
agbox allow laravel.com            # let the sandbox reach a domain (applies at once)
agbox blocked          # what the running sandbox tried to reach and was refused
agbox token set        # keep the agent's token on this machine (with agent_login: host)
agbox auth             # the credentials git may use (auth: in agbox.yaml) and whether each is ready
agbox auth set NAME    # store a git token kept on this machine (also asked for at the first start)
agbox reset            # stop this folder's sandboxes, remove its image and generated files (and an old .agbox/); --all: also the login and approvals
```

## Beta

agentic-sandboxes is in beta and under active development. `agbox.yaml` and
the commands may still change between releases; [CHANGELOG.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/CHANGELOG.md)
says when they do.

Please report problems at [GitHub Issues](https://github.com/from-developers-for-developers/agentic-sandboxes/issues), with the command you
ran, what agbox printed, and the relevant part of your `agbox.yaml`. Report a
way out of the sandbox privately, as [SECURITY.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/SECURITY.md) describes,
never in a public issue. Sanitise before pasting: never include the contents
of a hidden file.

Before you rely on it, read
[documentation/limitations.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/limitations.md): what the
sandbox does not protect against, and what it does not do yet.

## Getting started

### 1. Install

Python 3.10 or newer, [pipx](https://pipx.pypa.io/), and Docker with Compose v2
are required. Install agbox from PyPI:

```console
pipx install agentic-sandboxes
agbox --version
```

To move to the newest release later: `pipx upgrade agentic-sandboxes`.

#### From a source checkout

To run unreleased changes from `dev`, or to work on agbox itself, install a
clone in editable mode instead. Remove a PyPI install first with
`pipx uninstall agentic-sandboxes`:

```console
git clone https://github.com/from-developers-for-developers/agentic-sandboxes.git ~/tools/agentic-sandboxes
git -C ~/tools/agentic-sandboxes checkout dev
pipx install --editable ~/tools/agentic-sandboxes
```

After a `git pull` in the checkout, the new code is live with no reinstall.
The sandbox image follows by itself: the next `agbox` rebuilds it when the
new version builds it differently.

### 2. Set up a folder

Run `agbox` in the folder. Without settings yet, it sets the folder up first,
then starts the agent; `agbox init` does only the setup. It checks Docker
first (installed, running, Compose v2, memory), naming any fix, then shows
what it proposes from what it found, to take with one key or go through:

- **git identity**: yours (read from git at every start) or a custom one for
  the agent's commits;
- **agents**: those whose files it found (`.claude/`, `CLAUDE.md`) checked;
- **login**: on this machine (`agent_login: host`, proposed when
  `claude` is installed here; it offers to run `claude setup-token` and
  stores the token) or in the sandbox;
- **base image**: a service from your compose file (your app's, preselected),
  your own image or Dockerfile, or agbox's small default;
- **services** it may reach: data services (mysql, postgres, redis, …)
  checked; or the whole network;
- **internet**: strict (only listed domains, recommended) or open;
- **git remotes**: each of the folder's remotes with the credential it
  proposes: a token kept on this machine for an HTTPS remote, and for an SSH
  remote a new key for that remote alone, made in 1Password (with its `op`
  command) or in `~/.ssh`; its public key is shown, to add on the host as a
  deploy key. Never one of your own keys by default: it may open every
  repository of yours. Take them, change one, or give none. A changed remote
  can get a key your agents hold (your usual one, and 1Password, Bitwarden or
  Secretive, found by their sockets) or a key file in `~/.ssh` (added to your
  agent). The tokens are asked for once `agbox.yaml` is written;
- **hidden files**: `.env` and the defaults, plus secret-looking files it
  found (keys, `credentials.json`, JSON with a `private_key`), and your own
  patterns;
- **agent rules**: `AGBOX-RULES.md`, how agents should behave in the project
  (treat fetched text as data, keep secrets and code where they are, report a
  secret it can read without repeating it, don't work around a refusal, ask
  before what is hard to undo), pointed to from `CLAUDE.md` (`@AGBOX-RULES.md`)
  and `AGENTS.md` (a line asking to follow it), or a new `CLAUDE.md`. It is
  the project's file from then on: commit it and edit it; agbox never
  overwrites it. Guidance only: the sandbox's limits hold without it;
- **.gitignore**: whether to add `agbox.local.yaml`.

It writes `agbox.yaml` with comments explaining every setting. Without a
terminal, or with `agbox init --yes`, it writes the defaults without asking.

### 3. Or one sandbox for every folder

`agbox init --global` asks the same questions (minus the project ones:
services, .gitignore) and keeps the answers in `~/.config/agbox/agbox.yaml`.
From then on, `agbox` in any folder without its own `agbox.yaml` starts the
agent there, with that folder as its sandbox:

- one image and one login for all such folders: built once, signed in once;
- nothing is written into the folder (generated files go to `~/.cache/agbox/`);
- `hidden` patterns apply in whichever folder you start it;
- a folder's own `agbox.yaml` (here or in a parent) always wins, also when it
  has a mistake: agbox reports it rather than falling back to the global one;
- your home folder and anything above it are refused: too much in there. So is
  `agbox init` there, or an `agbox.yaml` there that a folder below would use.

### 4. Start the agent

```console
agbox
```

The first start builds the sandbox image (a minute or two) and, unless the
login stays on this machine, asks you to sign the agent in; both are kept for
the next start.

## How it works

### What the agent gets

- **The folder**, mounted at the same path as on your machine, so absolute
  paths into it work the same inside. Only the folder is mounted: a sibling
  (`../other-project`), or the main repository of a git worktree, is not
  there unless you add it in `agbox.local.yaml` (see Customizing).
- **Not the files you hide**: every file matching `hidden` appears empty and
  read-only, every matching folder appears empty (an in-memory folder). The
  real files are untouched. Matches are looked up again on each start, so a
  secret created during a session is visible until the next one. Installed
  code is not searched: `node_modules`, `vendor`, `.tox`, `.nox` and Python
  or conda environments (a folder with `pyvenv.cfg` or `conda-meta`); list
  one in `hidden` (`.venv/`) to hide it whole. A
  hidden file the agent moves where it would be visible (renaming its folder
  to `node_modules`, say) stops the next start; `agbox approve` accepts a
  move you made yourself. On a
  case-insensitive disk (macOS's default), where `.ENV` opens `.env`, patterns
  ignore case and a hidden or read-only file is covered under every spelling
  of its name; a file whose name has too many spellings (over 2048, e.g.
  `.env.production`; names of up to 10 characters with a dot, such as
  `auth.json` or `master.key`, fit) stops the start with advice: move it into a hidden folder
  (folders are covered under any spelling), rename it, or keep the project on
  a case-sensitive APFS volume.
- **Its own login**, kept in a Docker volume, so you sign in once per folder.
  Nothing from your own agent setup (`~/.claude`) goes in.
- **Your git name and email**, so its commits are yours; optionally a
  credential for each git remote: an SSH key from your SSH agent, or a token
  kept on your machine, neither of which enters the sandbox (see "Git and
  credentials").
- **An unprivileged user** with your user and group ids, so the files it
  creates belong to you.
- **Your terminal's name**: `TERM`, `TERM_PROGRAM`, `COLORTERM` and
  `LC_TERMINAL` (with their versions) when set, so the agent's CLI recognises
  the terminal (Shift+Enter for a new line, colours).
- **Only the internet you allow, and never your machine**: `host.docker.internal`,
  the gateway of every network the sandbox joins (on Docker Desktop, a way to
  ports published on your machine), the local network and link-local and
  private IPv6 are blocked by a firewall rule set before the agent starts, and
  the proxy refuses them too (`host_access: true` lifts it). A Linux host's
  public address is not blocked: a service listening on it is reachable (see
  limitations.md). The proxy checks
  each plain `http://` request on its own: one request per connection, and
  its `Host` header, given once, must name the site that was checked.
  On the internet, only the domains on your outbound list are reachable (see
  below; `outbound: open` lifts it).
- **Only the services you list** from the folder's compose stack (`services:`),
  reachable by name over a private network; or a whole Docker network.
- **Git that runs only what you approved**: the hooks and config of every
  git directory in the folder (its own, submodules', nested repositories')
  are read-only inside, so the agent can commit and branch, but can't plant a
  hook, `core.hooksPath`, `core.fsmonitor` or filter driver there. A
  repository it creates, or a setting in a file agbox does not mount, is
  caught afterwards: when a session ends, agbox lists every new git setting
  or hook that would run a command on your machine, and the next start asks
  you first (`agbox approve` accepts them). Hook managers whose hooks live in
  the working tree (husky, pre-commit, lefthook) still run what the agent
  changed: review before committing.
- **No way to become root**: the agent runs with no capabilities, no sudo, and
  `no-new-privileges`, so it cannot change the firewall rule. Root itself
  gets only the few capabilities setting the sandbox up takes, and a session
  opened with `docker exec` none. Started any other way than as root (a
  `user:` in `agbox.local.yaml`), the sandbox refuses to start rather than
  run without its network rules.
- **Bounded**: at most 4096 processes and three quarters of Docker's memory,
  so a runaway build can't freeze Docker or the services beside it.

### agbox.yaml

An excerpt: the settings most folders use. `agbox init` writes all of them,
with comments, including `outbound`, `git.identity` and `agent_settings`.

```yaml
agents: [claude]
default_agent: claude

image:                 # empty: Debian slim + the agent's CLI
                       # or: python:3.12-slim | ./docker/dev/Dockerfile | service:app
services: [mysql]      # reach only these services of the folder's compose stack
network:               # or a whole network, e.g. myapp_default
host_access: false     # true: also reach this machine and the local network

auth:                  # credentials, by a name of your choice; see "Git and credentials"
  deploy:
    ssh: ~/.ssh/app_deploy.pub   # a key your SSH agent holds
git:
  access:              # which credential each remote uses
    origin: deploy

hidden:                # .gitignore-like: no "/" = any depth, trailing "/" = folders
  - .env
  - "*.key"
  - id_rsa
  - id_ed25519
  - secrets/

replace:               # shown instead of the real file or folder, read-only
  .env: .env.agbox     # e.g. a .env with local values only

host_values:           # read on this machine at every start, usable in install as $NAME
  TOOL_VERSION: some-tool --version | awk '{print $2}'

install:               # shell commands, run as root while building the image
  - apt-get update && apt-get install -y --no-install-recommends pipx
  - PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install some-tool==$TOOL_VERSION
```

### Git and credentials

The folder's remotes work in the sandbox as they do on your machine, for any
host: an SSH remote written with an alias of your `~/.ssh/config` (such as
`git@work-git:team/app.git`) reaches the host, user and port the alias
names, and each SSH host's key comes from your own `known_hosts` (a host you
never connected to gets a warning at start: connect once, `git fetch`, on
your machine).

To fetch and push, a remote needs a credential. `auth:` names each one;
`git.access` says which remote uses which:

```yaml
auth:
  deploy:
    ssh: ~/.ssh/app_deploy.pub   # or an `ssh-ed25519 AAAA…` line
  work:
    token: stored                # kept on this machine, never in agbox.yaml

git:
  access:
    origin: deploy                  # a remote, by its name
    git.example.com/team/*: work    # or the repositories under a path
    # "*": deploy                   # or every remote (SSH keys only)
```

- **`ssh:`** a key from your SSH agent, named by its public key. agbox finds
  the agent that holds it at each start (your usual agent, 1Password,
  Bitwarden, Secretive: whichever holds it), so there is no socket to
  configure. When no agent holds it and its private key sits next to the
  `.pub` file, agbox offers to add it to your agent. Inside the sandbox, the
  agent's socket is reachable only through a small filter that signs with
  the keys in use and refuses anything else (other keys, adding or removing
  keys, locking); your agent's own approval prompt still decides each use.
  Each remote gets a host of its own in the sandbox's ssh configuration,
  with its key alone, so two repositories on one host can use two deploy
  keys. A private key file works too, but is copied into the sandbox, where
  the agent can read it; agbox warns at each start.
- **`token: stored`** a token kept in the macOS Keychain (elsewhere
  `~/.config/agbox`), asked for at the first start in a terminal, or set with
  `agbox auth set NAME` (a user name, `x-token-auth` if you leave it empty,
  then the token). In the sandbox, git sends the remote to agbox's proxy,
  which adds the token to its git requests only (fetch and push) and passes
  them on over HTTPS; the agent never sees the token, and the proxy adds it
  for the repositories `git.access` gives it alone, never for the host's API.
  The remote keeps its URL, SSH or HTTPS. A token goes to remotes you name or
  a pattern matches, never to `"*"`. A token is kept per folder (`auth:` in
  your global settings: one for all folders). A host off the outbound list (a server of your own)
  needs `agbox allow HOST`; agbox says so at start.

Best is a credential for these repositories only: a deploy key, a repository
or project access token, or a fine-grained token. A remote's own name wins
over a pattern, a longer pattern over a shorter one, and `"*"` comes last. A
repository whose own remote has an SSH key gets a token only through
another remote of its own whose credential that token is (by its name, or
the most specific pattern it matches); that remote is pinned and shown like
any other. Two remotes of one repository can't have different tokens: the
start stops and says so.
`agbox auth` lists the entries and whether each is ready; `agbox auth clear
NAME` removes a stored token.

Every remote that gets a credential, with its URL, is part of what you
approve, whether `git.access` names it, a pattern matches it or `"*"` does:
an agent that pointed a remote elsewhere or added one (it can't write the
folder's git config, but could set up a repository of its own) gets the
next start to show the change ("remote origin: OLD → NEW, gets work") and
ask you first. A credential from your global settings going to a host for
the first time from this folder is said so. agbox follows a `.git` file only
into the worktree or submodule it really is, never into another repository
of yours.

`agbox init` does this for you in one step, "Git remotes": it proposes a
token for each HTTPS remote and a new key for each SSH remote; take them
with one key, change one remote, or give none. It asks for the tokens once
`agbox.yaml` is written.

### Keeping the agent's login out of the sandbox

By default the agent logs in inside the sandbox and keeps its login there,
where it can read it, and could send it anywhere it may connect. With
`agent_login: host` in `agbox.yaml`, the login stays on your machine:

```console
claude setup-token    # on your machine: a long-lived token for your subscription
agbox token set       # paste it; kept in the macOS Keychain (elsewhere ~/.config/agbox)
agbox token           # whether one is stored; `agbox token clear` removes it
```

The agent then holds a placeholder, and calls agbox's proxy in the sandbox
instead of the API; the proxy, running as a user of its own, puts your token
in its place on the way to `api.anthropic.com`. The token is mounted for the
proxy alone at each start and removed from agbox's state folder once no
sandbox of the folder runs. The agent can use your subscription while it
runs, but can't take the token with it. Only the API calls Claude Code makes
(`GET` and `POST` to `/v1/messages`, `/v1/models`) go through; anything else
on that port is refused, and with `outbound: strict` the outbound list still
decides whether the API is reachable. Without a stored token the sandbox doesn't start. If a login is
still stored in the sandbox from before, each start says so and how to
remove it.

### The image keeps itself up to date

`agbox agent` rebuilds the sandbox image by itself, and says why, when what
it was built from changed:

- a `host_values` result (e.g. you upgraded a tool on your machine, and the
  sandbox should run the same version),
- the base image (e.g. you rebuilt your app's dev image),
- the recipe: `image`, `install`, or a new agbox version.

Other settings, `agent_settings` among them, apply at the next start without
a rebuild.

### Settings the agent can't change

`agbox.yaml` and `agbox.local.yaml` are in the folder the agent works in,
so they are read-only inside the sandbox when they exist at the start (so is
`AGBOX-RULES.md`, so the agent can't rewrite its own rules) (an
`agbox.local.yaml` the agent creates is not used until you approve it), and agbox only starts with settings
you approved. The first start in a folder shows the settings and asks too, unless you
created them yourself with `agbox init`: a cloned repository's `agbox.yaml`
was written by someone else. When they changed since your last approval (by you, or by
anything that could write to the folder), agbox shows the difference and asks
first; without a terminal it refuses until you run `agbox approve`. The
approved copies are kept in `~/.config/agbox/`, out of the sandbox's reach,
and they are what is used: compose gets the approved `agbox.local.yaml`, not
the folder's file. This matters because the settings decide what is hidden,
what is mounted, and which `host_values` commands run on your machine. Those
commands run in `~/.config/agbox/`, not in the folder, so they can't pick up
files the agent left there.

Nor can a link in the folder point agbox elsewhere: the files it generates
live in `~/.cache/agbox/`, and a `.git`, git directory, `hooks` or
`config` (the folder's own, a submodule's or a nested repository's),
or `replace` source in the folder that is a symbolic link is refused, since
mounting it would expose whatever it points to. A key file or `.pub` file
`auth:` names is refused anywhere in the folder.

The same goes for the agent's own settings. `agent_settings:` in
`agbox.yaml` become the agent's managed settings (for Claude:
`/etc/claude-code/managed-settings.json`), written by agbox outside the folder
at each start and mounted read-only, so a change applies at the next start
without rebuilding the image. They win over the folder's own settings, such
as a committed `.claude/settings.json`, and the agent can read them but not change them. agbox's only default is
turning off Claude's own command sandbox, since agbox already is the sandbox;
permission prompts stay on unless you set otherwise.

`replace` wins over `hidden` for the same path, so keep `.env` in `hidden` as
the fallback. Prefer it to passing values with `env_file:` in `agbox.local.yaml`:
real environment variables beat what frameworks load from files, so a test
run could pick up your development database instead of the test one.

`image: service:app` uses whatever the `app` service of the folder's compose
file uses (building it first if needed), so the sandbox has the same tools as
your dev environment. Base images must be Debian/Ubuntu (apt) or Alpine (apk)
based; agbox installs `python3` (3.7 or newer) into them for its proxy, SSH agent
filter and start-up.

What the image is built from is approved like the settings, since it is in
the folder and is built on your machine with the whole internet: for
`image: ./Dockerfile`, the Dockerfile's text; for `image: service:app`, the
service's `image` and `build` as `docker compose config` resolves them, its
Dockerfile, and the compose project name (which also decides whose containers
`services:` reaches). The first start shows them; a change shows the
difference and asks first, and `agbox approve` accepts it. A Dockerfile is
built from the approved text, with its own folder as the context less every
`hidden` and `replace`d path, so `COPY .env` finds nothing; a Dockerfile
reached through a link in the folder is refused. A service is built
from its approved `image` and `build` alone, without the folder's `.env`.
agbox's own compose calls load no remote `include:` (git or OCI), which
compose would fetch on your machine with `.env` values in its address. A
service build that uses `ssh`, `secrets` or `additional_contexts` hands files
of your machine to the build and is refused: build that image yourself and
name it in `image:`.

Tools installed in `install` must end up somewhere every user can run them
(`/usr/local/bin`); the agent runs as an unprivileged user, not root.

### The outbound list

With `outbound: strict` (the default), the sandbox reaches the internet only
through a small proxy inside it, and only for domains on your list. The
firewall lets nothing else out, so a tool that ignores the proxy fails rather
than slips past it. HTTPS is not decrypted: the proxy sees which domain a
connection is for, not what is sent, and checks that the TLS handshake asks
for that same domain, so a connection to an allowed server can't be turned to
another site it hosts.

The list ships with what an agent usually needs: Claude (`anthropic.com`,
`claude.ai`, `claude.com`), the git hosts, GitHub downloads and the PHP, JS and
Python package registries. A domain includes its subdomains, on ports 443, 80
and 22 (git over SSH); `agbox allow example.com:8443` adds another port. The
hosts packages are published to (`upload.pypi.org`, `test.pypi.org`,
`uploads.github.com`) are refused by default; `agbox allow` lifts that.

```console
agbox domains                    # the list in effect here, and where each entry comes from
agbox allow laravel.com          # for this folder
agbox allow --global sentry.io   # for every folder
agbox deny npmjs.org             # also takes a default off, or a subdomain of an allowed one
agbox blocked                    # what the running sandbox was refused
```

Changes apply at once in running sandboxes. The list lives on your machine in
`~/.config/agbox/`, not in the folder, so neither the agent nor a commit that
you pull can widen it. When the agent hits a refused domain, the error tells
it to ask you for `agbox allow …`.

Good to know:

- **An allowed domain is still a way out.** With GitHub allowed, an agent with
  credentials could push code there. The list narrows where things can go.
- **Web search still works**: Claude's search runs on Anthropic's side. Opening
  a page on an unlisted site (docs, a forum) needs `agbox allow`.
- **git over SSH** goes through the proxy too, to listed hosts only.
- **Services and joined networks** are reachable directly, as before. Building
  the image (`install:`) has the whole internet.
- **DNS answers only for services**: the sandbox resolves the names of its
  services and containers (`mysql`), and with `host_access`
  `host.docker.internal`; every other name is "not found", so a lookup can't
  carry data out. Tools reach websites through the proxy, which resolves them.
  With `outbound: open`, lookups are not filtered.
- Claude's telemetry and error reports are switched off in the sandbox.

### Customizing

Everything else is plain Docker Compose. Put it in `agbox.local.yaml`
(personal, keep it out of git; commit `agbox.yaml`) next to `agbox.yaml`: it
is merged over the generated file on every run. Relative paths in it resolve
from the folder it is in. With global settings, it is
`~/.config/agbox/agbox.local.yaml`, and relative paths resolve from there. Like `agbox.yaml`, it is used only as you approved
it: compose gets the approved copy, never the folder's file. `${VAR}` in it
takes values from your shell environment only, not from the folder's `.env`.

Settings there that take a protection away (`privileged`, `cap_add`, the
Docker socket, `network_mode: host`, `user`, `entrypoint`, an `AGBOX_`
variable, …) are named when you approve them, and the question says so.

```yaml
services:
  claude:
    environment:
      APP_ENV: testing
    mem_limit: 16g      # more than three quarters of Docker's memory
    volumes:
      - type: bind
        source: /Users/me/Projects/shared-lib
        target: /Users/me/Projects/shared-lib
        read_only: true
```

agbox writes the files it generates (Dockerfile, compose file, entrypoint) to
`~/.cache/agbox/folders/`, outside the folder, where the agent cannot change
them. A `.agbox/` folder left by an earlier agbox version is no longer used and
can be deleted.

[documentation/architecture.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/architecture.md) describes the
pieces behind this: the generated files, the entrypoint, the proxy, and where
agbox keeps its state.

### Your project's scripts and your agent

Inside the sandbox, `AGBOX=1` is set, so a project's own scripts can work
both there and on your machine. [AGBOX.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/AGBOX.md) is a
short page for your project that says what is different inside and how to
write utilities that work in both places. Copy it into your project and
point your agent to it: `@AGBOX.md` in `CLAUDE.md`, or a line in
`AGENTS.md`.

### The agent checks its own sandbox

On a folder's first start, the agent begins with `/agbox-self-analysis`, a
skill agbox puts in the sandbox: it checks that the tools, versions, domains,
services and files the project needs are there, without changing anything,
and ends with what is missing: a block to paste into `agbox.yaml`, with the
reason for each line, and the `agbox allow` commands to run on your machine.
After you change `agbox.yaml` or `agbox.local.yaml`, the next start runs it
again, told which settings changed, so it checks only what they affect.
Run it yourself any time with `/agbox-self-analysis`; `self_analysis: false`
turns the automatic runs off. It never runs when you start the agent with
arguments of your own (`agbox agent -- …`).

## Releases and branches

Every push to `main` that changes the package publishes the next release to
PyPI as `agentic-sandboxes`, after the automated checks pass, and tags it;
CI numbers it, so agbox is released as `0.1.0b1`, `0.1.0b2`, and so on while
in beta. `dev` is never published: unreleased changes are used from a clone,
`pipx install --editable`, which follows whichever branch the checkout tracks.

See [releases and development builds](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/development-releases.md)
for the release process, versioning and publishing setup. The branches serve
these purposes:

| Branch | Use it for |
| --- | --- |
| `main` | The released code. A fix for a bug found in `main` branches from `main` and is merged back into `main`. |
| `dev` | The next release. New functionality, and fixes for bugs found in `dev`, branch from `dev` and are merged back into `dev`. `dev` is merged into `main` by hand when it is released. Install it from a clone to try unreleased changes. |

## Supported platforms

agbox supports Python 3.10 and newer on macOS and Linux, with Docker Desktop,
OrbStack, Colima or Docker Engine, and Compose v2. Sandbox images must be
based on Debian/Ubuntu (apt) or Alpine (apk), with Python 3.7 or newer from
their packages. Native Windows is not supported;
WSL may work but is not tested.

## Documentation

- [architecture.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/architecture.md) describes the modules, the
  files agbox generates, what happens at a start, and where state is kept.
- [limitations.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/limitations.md) lists what the sandbox does
  not protect against, and what agbox does not do yet.
- [development-releases.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/development-releases.md) covers
  branches, versioning and the release pipeline.
- [AGBOX.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/AGBOX.md) is a page to copy into your
  project, for your agent and your scripts: what is different in the sandbox.
- [python-agent-rules.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/documentation/python-agent-rules.md) is the set of
  engineering rules the code is held to.

### Related projects

- [Docker Sandboxes](https://docs.docker.com/ai/sandboxes/) (`sbx`): a microVM
  per agent with its own Docker, credentials injected by a host proxy. Stronger
  isolation, but no access to a stack running on your machine.
- [Claude Code dev container](https://code.claude.com/docs/en/devcontainer):
  Anthropic's reference container with an outbound firewall.
- [kanaka/contagent](https://github.com/kanaka/contagent): a container runtime
  for many agents and tools, with a bridge to selected host commands.

agentic-sandboxes focuses on keeping secrets inside the folder out of reach
and on working next to an existing Docker Compose setup.

## Development

For fresh-clone setup and the complete check list, see
[CONTRIBUTING.md](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/CONTRIBUTING.md).

```console
scripts/test
.venv/bin/python scripts/check_release_gates.py
.venv/bin/python scripts/check_distribution.py
```

`scripts/test` creates or reuses `.venv` with a Python version supported by
`pyproject.toml`, then runs ruff, mypy and the test suite. Set `AGBOX_PYTHON`
to choose the interpreter for a new environment, and `AGBOX_VENV` to use an
environment elsewhere than `.venv`. The checks always import the checkout's
own `src`.

Pushes to `dev` run the same checks in CI and publish nothing; releases are
published from `main`.

## License

agentic-sandboxes is free software licensed under the GNU General Public
License v3.0 or later (GPL-3.0-or-later).

See [LICENSE](https://github.com/from-developers-for-developers/agentic-sandboxes/blob/main/LICENSE) for the full license text.

### Use with other projects

Using agentic-sandboxes to run an agent on another project does not by itself
impose the GPL license on that project, its source code, its configuration, or
anything the agent produces from it.
