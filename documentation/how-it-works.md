# How it works

agbox generates a Docker Compose project for the folder (outside it, in
`~/.cache/agbox/folders/`, where the agent can't change it), builds an image
with the agent's CLI on your base image, and starts the agent in it.
[architecture.md](architecture.md) describes the modules, the generated files,
what happens at a start, and where state is kept.

## What the agent gets

- **A clone of the folder's repository**, its own, in a Docker volume at
  the folder's path, so absolute paths into it work the same inside. Your
  folder itself is not mounted: your commits go in at each start, and only
  the agent's commits come out, when you fetch them, beside files of the
  shared folder and `sandbox.copy` (see
  [isolated-workspace.md](isolated-workspace.md)). The folder must be the
  top of a git repository with a commit. A sibling (`../other-project`) is
  not there unless you add it (`sandbox.projects`, a clone of its own).
- **Not the files you hide**: every file of the commit checked out where you
  started agbox that matches `security.hidden` appears empty and read-only
  in the clone, every matching folder appears empty (an in-memory folder).
  Matches are found with git at each start, not by searching your folder,
  and letter case is ignored: `.env` hides a committed `.ENV` too.
  Installed code is not searched: `node_modules`, `vendor`, `.tox`, `.nox`
  and Python or conda environments (a folder with `pyvenv.cfg` or
  `conda-meta`); list one in `security.hidden` (`.venv/`) to hide it whole.
  Files git doesn't hold never reach the clone, except `sandbox.copy`
  entries, the shared folder's (`.agbox/shared`) and new files you staged
  (your uncommitted work), all leaving out what `hidden` matches.
- **A placeholder for its login**, which its proxy swaps for the token or
  API key stored on your machine (`agbox token set`); its settings and
  history are kept in a Docker volume. Nothing from your own agent setup
  (`~/.claude`, `~/.codex`) goes in.
- **Your variables** (`agent.env`), in its managed settings: the agent and
  what it runs get them, the sandbox's set-up and proxy don't.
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
  (`security.host_ports` opens the TCP ports it lists on this machine's
  addresses, and nothing else of it). A Linux host's public address is
  not blocked (see [limitations.md](limitations.md)). The proxy checks each
  plain `http://` request on its own: one request per connection, and its
  `Host` header, given once, must name the site that was checked. On the
  internet, only the domains on your outbound list are reachable.
- **Only the services you list** from the folder's compose stack
  (`sandbox.services`), reachable by name over a private network.
- **No way to become root**: the agent runs with no capabilities, no sudo, and
  `no-new-privileges`, so it cannot change the firewall rule. Root itself
  gets only the few capabilities setting the sandbox up takes, and a session
  opened with `docker exec` none. Started any other way than as root (a
  `docker compose run --user`), the sandbox refuses to start rather than
  run without its network rules.
- **One folder to propose in**: `/run/agbox/proposal`, the only
  folder of agbox's state the agent can write, where it writes what it proposes for its
  sandbox (see below), and agbox's skills: agbox-self-analysis, started by
  agbox, agbox-project-setup, which agbox starts when you leave the setup to
  the agent, and `/agbox-setup` and `/agbox-security-check` (which checks from
  the inside that the sandbox holds and lists the secrets left readable),
  which only you start (in Codex, with `$` instead of `/`).
- **Bounded**: at most 4096 processes and three quarters of Docker's memory
  (`sandbox.memory` in `agbox.local.yaml` sets another limit), so a runaway
  build can't freeze Docker or the services beside it.

## Settings the agent can't change

The settings agbox reads are your folder's, which the agent never writes:
the clone's committed `agbox.yaml` is the agent's to change, like any file it
commits, and nothing on your machine reads it until you take its commits in.
`AGBOX-RULES.md` is your folder's, read-only over the clone's, so the agent
can't rewrite its own rules. agbox only starts with settings you approved.
The first start in a folder shows the settings and asks too, unless you
created them yourself with `agbox init`: a cloned repository's `agbox.yaml`
was written by someone else. When they changed since your last approval (by
you, or by a commit you took in), agbox shows each change and asks first;
without a terminal it refuses until you run `agbox approve`. The approved copies are
kept in `~/.config/agbox/`, out of the sandbox's reach. agbox writes the
sandbox's compose file itself from the settings as approved; nothing of the
folder's is merged into it.
This matters because the settings decide what is hidden, what is mounted
(`sandbox.mounts`),
and which `sandbox.host_values` commands run on your machine.

The agent can only propose. One folder of agbox's state is mounted writable
at `/run/agbox/proposal`; what the agent writes there is read when its
session ends, on your machine, without following links and up to 64 KiB.
Anything but additions to `sandbox.install`, `sandbox.setup` and
`sandbox.services`, a
`sandbox.image` (by name, or a Dockerfile in the folder) and domains, each
with its reason, is refused whole. The one run that sets the sandbox up, when
you left that to the agent in `agbox init`, may hold more (see
[configuration.md](configuration.md#letting-the-agent-set-it-up)); a note in
agbox's state, out of the sandbox's reach, says it is that run. agbox shows
the rest one change at a time; only after a yes to each does it edit
`agbox.yaml` (checking that the result means the old settings plus the
proposal, nothing else) and allow the domains. The edited
file is approved when the one it changed was; otherwise the next start shows
the difference, as for any change. A Dockerfile the proposal names is
still shown and asked about before it is built. When the sandbox won't start
with the change, `agbox.yaml` goes back as it was and the agent is told so,
without the error, which stays in your terminal. The folder is left out of
the image's build context.

Nor can a link in the folder point agbox elsewhere: the files it generates
live in `~/.cache/agbox/`, and a `replace` source in the folder that is a
symbolic link is refused, since mounting it would expose whatever it points
to, and agbox never writes through a link in the folder.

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
than slips past it. The proxy logs where each of its connections went and how
many bytes passed, on your machine, out of the agent's reach
(`agbox egress-log`). HTTPS is not decrypted, but for the hosts of
`security.api_tokens`, `security.inject` and `security.limits`, and Codex's API: the proxy sees which domain a
connection is for, not what is sent, and checks that the TLS handshake asks
for that same domain, so a connection to an allowed server can't be turned to
another site it hosts. git over SSH doesn't leave the sandbox: every SSH
remote is reached over HTTPS (see
[git-and-credentials.md](git-and-credentials.md)). The sandbox resolves the names of its services and containers
(`mysql`), and with `security.host_ports` `host.docker.internal`; every
other name is "not found", so a lookup can't carry data out. With
`security.outbound: open`, lookups are not filtered.

Tokens the agent may use but never read (its login,
git's from `git.access`, a remote MCP server's from its `auth:`, and a tool's from
`security.api_tokens`) reach the proxy alone: each
is mounted into a folder only root may enter, copied at the start where only
the proxy's user can read it, and, but for a tool's, added by the proxy to
plain-HTTP calls made to its own ports, for the hosts, paths and methods the settings give it.
A remote MCP server's calls come to port 3131 as `/HOST/PATH`, the URL agbox
writes into the agent's MCP servers; any other host or method is refused.

To a host of `security.limits` the proxy passes only the HTTP methods given
(`GET`, `HEAD`), at the paths given, which it can tell as it opens that host's connections.

A secret of `security.inject` (a test login's password, a 2FA code) goes into
the one field, parameter or header its rule names, where the script sent its
placeholder; the proxy stars it out of the site's answers. A new test user's
password is calculated there, from a master secret and the name the script
gives, so none is stored. To a mailbox (`imaps://`) the proxy speaks IMAP
itself: it puts the password into the login and passes on only the commands
that read.

A command-line tool's token (`security.api_tokens`) is added to the tool's own
HTTPS requests, so the proxy ends the TLS of those hosts' connections. At each
start root makes a certificate authority limited to those hosts, signs one
certificate with it, deletes its key, and adds it to what the sandbox trusts;
the certificate's key is the proxy's alone. Each request is checked and sent
on over HTTPS of the proxy's own, one per connection.
Codex's login is added the same way, since Codex calls its API at its real
address alone: only the calls agbox lists for it pass, and the rest of that
host is refused. With `security.outbound: open`, a sandbox running Codex sends
its other HTTPS connections through the proxy too, which passes them on
unopened, but for those to your machine, which it refuses.
With `security.mcp_log`, the calls of remote servers without a token go there
too, all as `/NAME/PATH`, and only to each server's own URL. The proxy reads
a copy of what passes, once it has passed, and appends to a log that root
opened for it in a folder of your machine only root may enter in the sandbox.
