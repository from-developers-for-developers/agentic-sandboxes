---
name: agbox-self-analysis
description: Check that this agbox sandbox has everything the project needs (tools, versions, domains, services, files) and tell the user exactly what to add to agbox.yaml, and why. Use when agbox starts the session with it, or when the user asks whether the sandbox is ready.
argument-hint: "[why it runs: first start, or which settings changed]"
---

# agbox self-analysis

You run inside agbox, a Docker sandbox that sees only this project folder.
Find out whether the project can be worked on here, and tell the user what is
missing in a form they can paste. You only look: don't install anything,
don't change files, don't fix what you find.

Why this runs now: $ARGUMENTS

- **First start** (or no reason given): check everything below.
- **Settings changed**: check only what those changes affect, and say in one
  line what you skipped and why. A new `sandbox.install` line: check that
  tool. A new domain or `security.outbound`: the network. A new
  `sandbox.image`: the whole toolchain.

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

## agbox.yaml, for your suggestions

The user's settings are `agbox.yaml` in the folder; if it is not there, they
use global settings on their machine, which you can't read. You can't change
either: suggest, the user applies it on their machine. The settings are in
groups; write a suggestion under its group:

- `sandbox.image`: the base image (`python:3.12-slim`, a Dockerfile path,
  `service:app` for what a compose service uses). Debian/Ubuntu or Alpine.
- `sandbox.install`: shell commands run as root while the image is built,
  with the whole internet. The usual place for a missing tool or version.
- `sandbox.host_values`: values read on the host at each start, usable in
  `install` as `$NAME` (e.g. `NODE_VERSION: node --version`, to match the
  host).
- `sandbox.services`: the project's compose services to reach by name.
- `sandbox.network`: a whole Docker network to join.
- `security.host_access: true`: reach the host and the local network
  (weakens the sandbox; say so).
- `security.replace`: show a file in place of a hidden one, e.g.
  `.env: .env.agbox`.
- Domains are not in agbox.yaml: the user runs `agbox allow DOMAIN` on their
  machine (it applies at once).
- Anything else Docker Compose can do (environment variables, extra mounts)
  goes in `agbox.local.yaml`, under `services:` and `claude:`.

For example:

```yaml
sandbox:
  install:
    - apt-get update && apt-get install -y php8.3-cli   # the project needs PHP 8.3
```

## Your answer

Short, in this order:

1. **Ready**: one line per area that is fine.
2. **Missing**: one line each: what, and what fails without it.
3. **Add to agbox.yaml**: one YAML block to paste, with a comment on every
   line saying why it is needed. Merge with what is already there; versions
   pinned to what the project asks for.
4. **Run on your machine**: `agbox allow …` and other host commands, one per
   line, each with its reason.
5. **In the project** (optional): scripts or settings that should change to
   work in both places; describe, don't apply.

Leave out a section with nothing in it. End by saying that changed settings
are asked about at the next start, and the image is rebuilt by itself. If
everything is ready, say so in one line.
