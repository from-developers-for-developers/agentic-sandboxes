# How it works

agbox generates a Docker Compose project for the folder (outside it, in
`~/.cache/agbox/folders/`, where the agent can't change it), builds an image
with the agent's CLI on your base image, and starts the agent in it.
[architecture.md](architecture.md) describes the modules, the generated files,
what happens at a start, and where state is kept.

## What the agent gets

- **The folder**, mounted at the same path as on your machine, so absolute
  paths into it work the same inside. Only the folder is mounted: a sibling
  (`../other-project`), or the main repository of a git worktree, is not
  there unless you add it under `compose:` in `agbox.local.yaml`.
- **Not the files you hide**: every file matching `security.hidden` appears
  empty and read-only, every matching folder appears empty (an in-memory
  folder). The real files are untouched. Matches are looked up again on each
  start, so a secret created during a session is visible until the next one.
  Installed code is not searched: `node_modules`, `vendor`, `.tox`, `.nox`
  and Python or conda environments (a folder with `pyvenv.cfg` or
  `conda-meta`); list one in `security.hidden` (`.venv/`) to hide it whole. A hidden
  file the agent moves where it would be visible (renaming its folder to
  `node_modules`, say) stops the next start; `agbox approve` accepts a move
  you made yourself. On a case-insensitive disk (macOS's default), where
  `.ENV` opens `.env`, patterns ignore case and a hidden or read-only file is
  covered under every spelling of its name; a file whose name has too many
  spellings (over 2048, e.g. `.env.production`; names of up to 10 characters
  with a dot, such as `auth.json` or `master.key`, fit) stops the start with
  advice: move it into a hidden folder (folders are covered under any
  spelling), rename it, or keep the project on a case-sensitive APFS volume.
  `agbox init` proposes hiding such a file's folder along with the pattern.
- **Its own login**, kept in a Docker volume, so you sign in once per folder;
  or, with `agent.login: host`, a placeholder its proxy swaps for your token.
  Nothing from your own agent setup (`~/.claude`) goes in.
- **Your git name and email**, so its commits are yours; optionally a
  credential for each git remote that never enters the sandbox (see
  [git-and-credentials.md](git-and-credentials.md)).
- **An unprivileged user** with your user and group ids, so the files it
  creates belong to you.
- **Your terminal's name**: `TERM`, `TERM_PROGRAM`, `COLORTERM` and
  `LC_TERMINAL` (with their versions) when set, so the agent's CLI recognises
  the terminal (Shift+Enter for a new line, colours).
- **Only the internet you allow, and never your machine**:
  `host.docker.internal`, the gateway of every network the sandbox joins (on
  Docker Desktop, a way to ports published on your machine), the local
  network and link-local and private IPv6 are blocked by a firewall rule set
  before the agent starts, and the proxy refuses them too
  (`security.host_access: true` lifts it). A Linux host's public address is
  not blocked (see [limitations.md](limitations.md)). The proxy checks each
  plain `http://` request on its own: one request per connection, and its
  `Host` header, given once, must name the site that was checked. On the
  internet, only the domains on your outbound list are reachable.
- **Only the services you list** from the folder's compose stack
  (`sandbox.services`), reachable by name over a private network; or a whole
  Docker network.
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
  `user:` under `compose:` in `agbox.local.yaml`), the sandbox refuses to start rather than
  run without its network rules.
- **One folder to propose in**: `/run/agbox/proposal`, the only writable
  folder of agbox's state, where the agent writes what it proposes for its
  sandbox (see below), and agbox's skills: agbox-self-analysis, started by
  agbox, and `/agbox-setup` and `/agbox-security-check` (which checks from
  the inside that the sandbox holds and lists the secrets left readable),
  which only you start.
- **Bounded**: at most 4096 processes and three quarters of Docker's memory,
  so a runaway build can't freeze Docker or the services beside it.

## Settings the agent can't change

`agbox.yaml` and `agbox.local.yaml` are in the folder the agent works in, so
they are read-only inside the sandbox when they exist at the start (so is
`AGBOX-RULES.md`, so the agent can't rewrite its own rules), an
`agbox.local.yaml` the agent creates is not used until you approve it, and
agbox only starts with settings you approved. The first start in a folder
shows the settings and asks too, unless you created them yourself with
`agbox init`: a cloned repository's `agbox.yaml` was written by someone else.
When they changed since your last approval (by you, or by anything that could
write to the folder), agbox shows the difference and asks first; without a
terminal it refuses until you run `agbox approve`. The approved copies are
kept in `~/.config/agbox/`, out of the sandbox's reach, and they are what is
used: compose gets the `compose:` of the approved `agbox.local.yaml`, not
the folder's file.
This matters because the settings decide what is hidden, what is mounted,
and which `sandbox.host_values` commands run on your machine.

The agent can only propose. One folder of agbox's state is mounted writable
at `/run/agbox/proposal`; what the agent writes there is read when its
session ends, on your machine, without following links and up to 64 KiB.
Anything but additions to `sandbox.install` and `sandbox.services`, a
`sandbox.image` (by name, or a Dockerfile in the folder) and domains, each
with its reason, is refused whole. agbox shows the rest and asks; only on a
yes does it edit `agbox.yaml` (checking that the result means the old
settings plus the proposal, nothing else) and allow the domains. The edited
file is approved when the one it changed was; otherwise the next start shows
the whole difference, as for any change. A Dockerfile the proposal names is
still shown and asked about before it is built. When the sandbox won't start
with the change, `agbox.yaml` goes back as it was and the agent is told so,
without the error, which stays in your terminal. The folder is left out of
the image's build context.

Nor can a link in the folder point agbox elsewhere: the files it generates
live in `~/.cache/agbox/`, and a `.git`, git directory, `hooks` or `config`
(the folder's own, a submodule's or a nested repository's), or `replace`
source in the folder that is a symbolic link is refused, since mounting it
would expose whatever it points to. A key file or `.pub` file `auth:` names
is refused anywhere in the folder, and agbox never writes through a link in
the folder.

## What the image is built from

What the image is built from is approved like the settings, since it is in
the folder and is built on your machine with the whole internet: for
`sandbox.image: ./Dockerfile`, the Dockerfile's text; for
`sandbox.image: service:app`, the service's `image` and `build` as
`docker compose config` resolves them, its Dockerfile, and the compose
project name (which also decides whose containers `sandbox.services`
reaches). The first start shows them; a change shows the difference and asks
first, and `agbox approve` accepts it. A Dockerfile is built from the
approved text, with its own folder as the context less every hidden and
replaced path, so `COPY .env` finds nothing; a Dockerfile reached through a
link in the folder is refused. A service is built from its approved `image`
and `build` alone, without the folder's `.env`. agbox's own compose calls
load no remote `include:` (git or OCI), which compose would fetch on your
machine with `.env` values in its address. A service build that uses `ssh`,
`secrets` or `additional_contexts` hands files of your machine to the build
and is refused: build that image yourself and name it in `sandbox.image`.

## The outbound proxy

With `security.outbound: strict`, the sandbox reaches the internet only
through a small proxy inside it, and only for domains on your list. The
firewall lets nothing else out, so a tool that ignores the proxy fails rather
than slips past it. HTTPS is not decrypted: the proxy sees which domain a
connection is for, not what is sent, and checks that the TLS handshake asks
for that same domain, so a connection to an allowed server can't be turned to
another site it hosts. git over SSH goes through the proxy too, to listed
hosts only. The sandbox resolves the names of its services and containers
(`mysql`), and with `security.host_access` `host.docker.internal`; every
other name is "not found", so a lookup can't carry data out. With
`security.outbound: open`, lookups are not filtered.

Tokens the agent may use but never read (its login with `agent.login: host`,
git's from `git.access`, and a remote MCP server's from its `auth:`) reach the proxy alone: each
is mounted into a folder only root may enter, copied at the start where only
the proxy's user can read it, and added by the proxy to plain-HTTP calls
made to its own ports, for the hosts, paths and methods the settings give it.
A remote MCP server's calls come to port 3131 as `/HOST/PATH`, the URL agbox
writes into the agent's MCP servers; any other host or method is refused.
