---
name: agbox-self-analysis
description: Check that this agbox sandbox has everything the project needs (tools, versions, domains, services, files) and report what is missing. Use when agbox starts the session with it, or when the user asks whether the sandbox is ready.
argument-hint: "[why it runs: first start, a proposal applied, or which settings changed]"
---

# agbox self-analysis

You run inside agbox, a Docker sandbox that sees only this project folder.
Find out whether the project can be worked on here. Don't install anything,
don't change the project's files and don't fix what you find: the only file
you may write is the proposal, and only when the reason below says so.

Why this runs now: $ARGUMENTS

- **First start**: check everything below, then write a proposal for what
  is missing (see "The proposal").
- **agbox applied your proposal**: check what it names first (each tool's
  version, each domain once, each service by name), then anything it
  affects. Propose again only what still fails; if everything works, say so
  in one line and write no proposal.
- **agbox could not start with your proposal**: the error is in the user's
  terminal, not here; ask them to paste it, then find the cause (a package
  name, a version, an image tag) and propose the fix.
- **Settings changed**: check only what those changes affect, and say in one
  line what you skipped and why. A new `sandbox.install` line: check that
  tool. A new domain or `security.outbound`: the network. A new
  `sandbox.image`: the whole toolchain. Report only: write no proposal; if
  something is missing, tell the user that `/agbox-setup` proposes it.
- **No reason given**: check everything and report only, as above.

If `AGBOX` is not `1` in the environment, you are not in agbox: say so, stop.

## What to check

1. **What the project needs.** Read its manifests and version pins
   (`package.json`, lockfiles, `pyproject.toml`, `composer.json`, `go.mod`,
   `Cargo.toml`, `Gemfile`, `.tool-versions`, `.nvmrc`, `.python-version`,
   Dockerfiles, compose files, CI workflows, `Makefile`, the README's
   development section, `AGENTS.md`/`CLAUDE.md`). List the runtimes, package
   managers and command-line tools the usual work (build, run, check) uses.
2. **What the sandbox has.** For each one: is it installed, and is the
   version the one the project pins (`<tool> --version`)? Note the OS and
   architecture (`/etc/os-release`, `uname -m`).
3. **Files made on the host.** Installed dependencies and builds in the folder
   (`node_modules`, `.venv`, `vendor`, build output) may come from macOS:
   native binaries (`file` says Mach-O) and environments linking to host
   paths do not run here.
4. **The network.** `AGBOX_OUTBOUND` is `strict` or `open`. With `strict`,
   only the domains in `/run/agbox/outbound/domains` are reachable (each
   covers its subdomains on ports 443, 80 and 22, `:PORT` adds a port, `-`
   marks a refused one). Which registries, APIs and
   download hosts does the project need that are not listed? A refused request
   answers 403 "not on this sandbox's outbound list"; one quick request each is
   enough to confirm. With `strict`, only service names resolve
   (`getent hosts github.com` finds nothing, by design): a tool that fails
   with "could not resolve" is not using the proxy (`HTTPS_PROXY`), which is
   what to fix, not DNS.
5. **Services.** Databases, caches and other services the project's settings
   point to: are they reachable by name (`getent hosts <name>`, then the
   port)? The host and the local network are blocked unless
   `AGBOX_HOST_ACCESS` is `1`.
6. **Files it needs to run.** Settings files that read as empty are hidden by
   agbox: name the ones the project needs, never try to get around it. A
   stand-in with local values (`security.replace`) is the usual answer.
7. **Scripts that assume the host**: `docker`, `docker compose exec`, `sudo`,
   absolute paths of the user's machine, `~`. They need a branch on `AGBOX=1`.

## agbox's settings, for what you report

The user's settings are `agbox.yaml` in the folder; if it is not there, they
use global settings on their machine, which you can't read. What each
setting does:

- `sandbox.image`: the base image (`python:3.12-slim`, a Dockerfile path,
  `service:app` for what a compose service uses). Debian/Ubuntu or Alpine.
- `sandbox.install`: shell commands run as root while the image is built,
  with the whole internet. The usual place for a missing tool or version.
- `sandbox.host_values`: values read on the host at each start, usable in
  `install` as `$NAME` (e.g. `NODE_VERSION: node --version`, to match the
  host). Only the user can add these.
- `sandbox.services`: the project's compose services to reach by name.
- `sandbox.network`: a whole Docker network to join.
- `security.host_access: true`: reach the host and the local network
  (weakens the sandbox; say so).
- `security.replace`: show a file in place of a hidden one, e.g.
  `.env: .env.agbox`.
- Domains: on the outbound list, on the user's machine (`agbox allow
  DOMAIN`).
- Anything else Docker Compose can do (environment variables, extra mounts)
  goes under `compose:` in `agbox.local.yaml` (e.g. `compose: {services:
  {claude: …}}`), the file that also holds the user's own settings (`auth`,
  `git`, `agent.login`).

@PROPOSAL_FORMAT@

## Your answer

Short, in this order:

1. **Ready**: one line per area that is fine.
2. **Missing**: one line each: what, and what fails without it.
3. **Proposed** (when you wrote a proposal): one line per entry, then tell
   the user to type `/exit` so agbox can ask them about it.
4. **For you to do**: what the proposal can't hold (settings only the user
   changes, scripts that assume the host), each with its reason; describe,
   don't apply.

Leave out a section with nothing in it. If everything is ready, say so in
one line.
