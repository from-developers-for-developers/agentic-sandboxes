# Security Policy

## Supported versions

Security fixes are provided for the latest released version of
agentic-sandboxes. The project is currently in beta; users of a development
checkout should update to the latest commit before reporting a vulnerability.

| Version | Supported |
| --- | --- |
| Latest release | :white_check_mark: |
| Earlier releases | :x: |

## What counts as a vulnerability

agbox is a sandbox, so a vulnerability is a way for the agent inside it to do
what the sandbox says it cannot. For example:

- reading a file that `security.hidden` matches, or anything outside the folder;
- reaching the host (but a port `security.host_ports` lists), the local
  network, or a service not listed;
- with `security.outbound: strict`, connecting to a domain not on the list, or
  widening the list from inside;
- changing the settings, `.git/hooks`, `.git/config` or the agent's managed
  settings, or getting the host to run or build something it wrote without
  the user approving it;
- having agbox apply a proposal the user did not agree to, or one that
  changes anything but `sandbox.install`, `sandbox.image`,
  `sandbox.services` and the outbound list, or getting agbox to read or
  write through the proposal folder anything outside it;
- gaining root or capabilities inside the container;
- with an `ssh:` key in `auth`, using a key `git.access` doesn't use, or
  doing anything with your SSH agent but listing and signing with those keys;
- with a `token:` in `auth`, reading the token, or having the proxy send it
  with a request to a repository `git.access` doesn't give it.

What [documentation/limitations.md](documentation/limitations.md) lists as not
protected (data leaving through an allowed domain, DNS with `security.outbound: open`, a reachable container
that holds a hidden file, a hidden file in git history, hook managers in the
working tree, the shared kernel) is a known limitation, not a
vulnerability; ideas for closing one are welcome as a feature request.

## What agbox does on your machine

The trust boundary, so you can check it rather than take it on faith:

**`agbox.yaml` is executable configuration.** `sandbox.host_values`
commands run on your machine through the shell, and `sandbox.install`
commands run while building the image. agbox runs settings only after you
approved them: the first start in a folder, and every change since, shows
them and asks. Review a cloned repository's `agbox.yaml` the way you would
its CI configuration. What the image is built from (a Dockerfile named in `sandbox.image`, or the build of the
compose service it names) is approved the same way, and so is what git in the
folder would run on your machine: hooks and settings that run a command.
The agent can propose additions to `sandbox.install`, `sandbox.image` and
`sandbox.services`, and domains to allow, in one file agbox mounts for it;
agbox shows them, each with the agent's reason, when the session ends, and
writes them into `agbox.yaml` only if you agree. Read an install command
before agreeing to it as you would one you were about to run.

**Your SSH agent, when you ask for it.** With an `ssh:` key in `auth`, agbox
finds the agent that holds it and mounts that agent's socket where only a
filter in the sandbox can reach it; the filter runs as root with no
capability but reading that socket, and passes on only listing and signing
with the keys `git.access` uses. The private keys stay in your agent.

**Git tokens, when you ask for them.** A `token: stored` entry in `auth`
keeps its token as the agent's token below is kept; the proxy's git port
adds it to the git requests of the repositories `git.access` gives it, and
nothing else.

**The agent's token.** `agbox token set` (or `agbox token setup`) keeps the
agent's token or API key in the macOS Keychain (elsewhere a
file only you can read in `~/.config/agbox/credentials/`). At each start agbox
copies it to its state folder in `~/.cache/agbox/`, also yours alone, mounts
it read-only into a folder only root can enter, and removes the copy once no
sandbox of the folder runs. In the sandbox the entrypoint hands it to the
proxy's user alone; the agent holds a placeholder, and the proxy puts the
token, in the header of its kind (`Authorization: Bearer` for a
subscription token, `x-api-key` for an API key), into the agent's `GET` and
`POST` calls to its API paths on `api.anthropic.com`, over HTTPS with the
certificate checked, and nowhere else; any credential header the agent sent
is dropped. `agbox token setup` runs `claude setup-token` in a throwaway
container of the sandbox image, with nothing of your machine mounted, and
stores the token it prints without showing it.

**agbox runs Docker for you.** It builds images, creates networks, connects
the services you list to the sandbox's network, and runs containers, all
named after the folder and a hash of its path. The container drops every
capability but the few its setup as root takes (switching user, and
`NET_ADMIN` for the firewall rules, with the proxy or the SSH agent filter
changing folder owners); the agent and a `docker exec` session as `agent`
get none. Compose settings in `agbox.local.yaml` that take a protection away
(`privileged`, `cap_add`, the Docker socket, host namespaces, …) are named
when you approve them.

**agbox reads Docker Desktop's settings, never changes them.** With Docker
Desktop, `agbox init` and each start read which folders it shares with its VM
(its `settings-store.json`) and when it was built (`docker version`). Each
warns, without refusing, when those folders hold your home folder, which a
container breaking out into the VM could then read and change, or when the
build is more than 6 months old, its VM's kernel missing security fixes. To
harden it, share only your projects' folders, `~/.cache/agbox`,
`~/.config/agbox/outbound` and the folder of the SSH agent socket agbox mounts
(see [documentation/limitations.md](documentation/limitations.md)).

**agbox makes no network requests of its own.** The sandbox reaches what you
allow it to; building the image fetches the agent's CLI and the packages your
`install` commands name.

**State on your machine**: approved settings, build inputs, git settings,
the device and inode of each hidden path, outbound lists, and the agent's token
outside the macOS Keychain in `~/.config/agbox/`, generated files (and, while
a sandbox runs, a copy of the agent's token) in
`~/.cache/agbox/`. agbox writes
nothing into the folder except `agbox.yaml` (and `.gitignore`, when `agbox
init` asks you). None of them holds the contents of a hidden file.

**Dependencies.** One runtime dependency, `PyYAML`, with no transitive
dependencies of its own. YAML is parsed with PyYAML's safe loader everywhere. The
proxy inside the sandbox uses the standard library only. CI audits the
installed set against known advisories on every run, and its GitHub Actions
are pinned to commit SHAs rather than movable tags.

## Reporting a vulnerability

Please do not report suspected vulnerabilities in a public issue or discussion.
Use [GitHub's private vulnerability reporting form](https://github.com/from-developers-for-developers/agentic-sandboxes/security/advisories/new)
for this repository instead.

Include the affected agbox version or commit, your platform and Docker
version, the relevant part of `agbox.yaml`, a minimal reproduction, and the
impact you observed. Never include the contents of a hidden file or other
secrets.

Maintainers will acknowledge a report within seven days and use the private
report to coordinate investigation, remediation, and disclosure. If a report
is not accepted, maintainers will explain the decision through that private
channel.
