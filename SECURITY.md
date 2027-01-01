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

- reading a file that `security.hidden` matches in its clone, or anything of
  your machine but the clone and the folders `sandbox.mounts` lists;
- reaching the host (but a port `security.host_ports` lists), the local
  network, or a service not listed;
- with `security.outbound: strict`, connecting to a domain not on the list, or
  widening the list from inside;
- changing anything in your folder on your machine (its files, settings,
  `.git/hooks`, `.git/config`): only commits come out, as `agbox/<branch>`
  refs, when you fetch them, and files of `sandbox.copy` and the shared folder
  (`.agbox/shared`) you choose to store in `agbox pull` (or in the same list
  when a session of `agbox my` ends). With `sandbox.shared: live`, which only
  you can set, the shared folder's files come out unasked: getting one
  anywhere else, a link, an executable or a hidden file out, or one of yours
  overwritten that you changed too, or deleted, is still a way out;
  changing the agent's managed settings, or
  getting the host to run or build something it wrote without the user
  approving it;
- having agbox apply a proposal the user did not agree to, or one that
  changes anything but `sandbox.install`, `sandbox.setup`, `sandbox.image`,
  `sandbox.services` and the outbound list (and, in the setup you left to the
  agent in `agbox init`, what
  [configuration.md](documentation/configuration.md#letting-the-agent-set-it-up)
  lists), or getting agbox to read or write through the proposal folder
  anything outside it;
- gaining root or capabilities inside the container;
- reaching an SSH key or SSH agent of yours (none goes into the sandbox;
  git reaches every remote over HTTPS);
- with a `token:` in `auth`, reading the token, or having the proxy send it
  with a request to a repository `git.access` doesn't give it;
- with `security.api_tokens`, reading the token, having the proxy send it to
  another host or outside the entry's `methods` and `paths`, or using the
  sandbox's certificate authority to stand in for a host;
- with `security.inject`, reading a secret or the master that new users'
  passwords are made from, or having the proxy put it
  anywhere but where a rule names (but for what limitations.md says of a
  secret the site sends back);
- with a mailbox of `security.inject`, changing anything in it, sending, or
  opening a folder its limit doesn't list;
- with `security.limits`, a request with another method, or outside its
  `paths` when it has any, reaching the site under a limited name, or a subdomain of it without a limit of its own (but
  for what limitations.md says of it);
- with `security.outbound: strict`, reading or changing the egress log from
  inside, or making a connection through the proxy that it leaves out (but
  for what limitations.md says of it);
- with `security.mcp_log`, reading or changing the log from inside, or using
  a token of `auth` on an MCP server without the call being logged;
- reading the agent's token, API key or ChatGPT login, or having the proxy
  send it anywhere but the agent's API paths; getting what renews a ChatGPT
  login into the sandbox at all.

What [documentation/limitations.md](documentation/limitations.md) lists as not
protected (data leaving through an allowed domain, DNS with `security.outbound: open`, a reachable container
that holds a hidden file, a hidden file in git history, hook managers that run
what the clone's commits hold, the shared kernel) is a known limitation, not a
vulnerability; ideas for closing one are welcome as a feature request.

## What agbox does on your machine

The trust boundary, so you can check it rather than take it on faith:

**`agbox.yaml` is executable configuration.** `sandbox.host_values`
commands run on your machine through the shell, and `sandbox.install`
commands run while building the image; `sandbox.setup` commands run in the
sandbox alone, as the agent's user, with its limits. agbox runs settings only after you
approved them: the first start in a folder, and every change since, shows
them and asks. Review a cloned repository's `agbox.yaml` the way you would
its CI configuration. What the image is built from (a Dockerfile named in
`sandbox.image`, or the build of the compose service it names) is approved
the same way. agbox writes the sandbox's Docker Compose file itself: no
setting passes Compose through (`compose:` is refused), and `agent.env` goes
into the agent's managed settings, never the container's environment, which
the set-up as root and the proxy read.
The agent can propose additions to `sandbox.install`, `sandbox.setup`,
`sandbox.image` and `sandbox.services`, and domains to allow, in one file
agbox mounts for it;
agbox shows them, each with the agent's reason, when the session ends, and
writes them into `agbox.yaml` only if you agree. When you leave the setup to
the agent in `agbox init`, that one run's proposal may also hold more hidden
patterns, stand-ins, files to copy, variables, MCP servers and which remotes
and hosts need a token; the session that writes the first one has no token but
the agent's own and no MCP server, and you give the tokens on your machine. Read an install command
before agreeing to it as you would one you were about to run.

**The agent works in a clone.** The folder is never mounted: the agent
works in a clone of its repository in a Docker volume, filled at each start
(and, with your new commits alone, while a session runs)
by a helper container with no network, which runs no hook, filter or driver
the clone's git config names. Your commits go in as a git bundle; your
uncommitted changes to the files git's index holds go in as a patch git
makes on your machine, less what `security.hidden` matches or
`security.replace` covers; untracked files stay out. The agent's commits
come out only when fetched, as `agbox/<branch>` refs, every object checked
by git; nothing else it writes reaches your folder, its git config or hooks, but
for files of `sandbox.copy` and the shared folder you choose to store in
`agbox pull`, or in the same list when a session of your personal sandbox
(`agbox my`) ends (never a
hidden one, a link, one in a `.git` folder or agbox's own settings), those of
the shared folder unasked with `sandbox.shared: live` in `agbox.local.yaml`
(off by default; none executable or with a dotted name), and a
branch you check out or take in `agbox git` (which runs no git hook), so
git on your machine runs nothing the agent wrote. Once you have a branch of
the agent's checked out, a hook manager whose hooks live in the working tree
runs the agent's at your next git commands.

**No SSH keys.** Git in the sandbox reaches every remote over HTTPS, an SSH
one rewritten by rules in the system git config agbox writes; `auth` takes
tokens alone (`ssh:` is refused), and no SSH key or SSH agent of yours goes
into the sandbox.

**Git tokens, when you ask for them.** A `token: stored` entry in `auth`
keeps its token as the agent's token below is kept; the proxy's git port
adds it to the git requests of the repositories `git.access` gives it, and
nothing else.

**Command-line tools' tokens, when you ask for them.** For the hosts
`security.api_tokens` lists, and no other (but `security.inject`'s, `security.limits`' and Codex's API, below), the proxy decrypts the sandbox's
HTTPS requests to add your token, and sends them on over HTTPS. The
certificate authority this takes is made in the sandbox at each start, trusted
there alone, limited to those hosts, and its key is deleted before the agent
runs.

**Secrets in requests, when you ask for them.** For the hosts of
`security.inject`'s rules the proxy decrypts the requests likewise, and puts
your secret (a test login's password, a 2FA code) where a rule says, in place
of the placeholder the sandbox holds. Where a field says `{created}` it puts a
password calculated from a master secret, which goes to no site. The session such a login gives is the
agent's to use.

**Read-only sites, when you ask for them.** For the hosts of
`security.limits` the proxy decrypts the requests likewise, and refuses every
method but those you list, any path outside `paths` when you list some, all
but for the exceptions you name; no secret is needed
for it.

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
container of agbox's own image (the default base with Claude Code alone,
never the folder's image or `sandbox.install`), with nothing of your machine
mounted, and stores the token it prints without showing it.

**Codex's login.** `agbox token setup codex` runs `codex login --device-auth`
in such a container, takes the login file from it without showing it, and
removes the container. The login is agbox's own, beside your Codex's, and is
kept where the agent's token is. Only your machine renews it, one agbox at a
time: the sandbox's proxy gets the access token and the account's id, and the
part that renews it stays on your machine. Codex gets a read-only login file
with made-up tokens (your account's id, user id and plan in it are real).
It takes no other address than its API's, so the proxy decrypts the sandbox's HTTPS connections to that one host
(`chatgpt.com`, or `api.openai.com` with an API key), with a certificate
authority as the one above. It adds the login to the exact calls agbox lists
and refuses every other one there.

**agbox runs Docker for you.** It builds images, creates networks, connects
the services you list to the sandbox's network, and runs containers, all
named after the folder and a hash of its path. The container drops every
capability but the few its setup as root takes (switching user,
`NET_ADMIN` and `NET_RAW` for the firewall rules, and changing the owners
of the proxy's folders, the proxy's logs and the session socket's relay); the agent and a
`docker exec` session as `agent` get none. Nothing in `agbox.local.yaml`
can add a capability, a privileged mode, the Docker socket or a host
namespace: agbox writes the compose file itself, and `sandbox.mounts`
refuses keys, credentials, sockets and system folders.

**agbox reads Docker Desktop's settings, never changes them.** With Docker
Desktop, `agbox init` and each start read which folders it shares with its VM
(its `settings-store.json`) and when it was built (`docker version`). Each
warns, without refusing, when those folders hold your home folder, which a
container breaking out into the VM could then read and change, or when the
build is more than 6 months old, its VM's kernel missing security fixes. To
harden it, share only your projects' folders, `~/.cache/agbox`,
`~/.config/agbox/outbound` and the folders `sandbox.mounts` lists
(see [documentation/limitations.md](documentation/limitations.md)).

**agbox makes few network requests of its own.** It asks for the latest
version of the agent's CLI, at most once a day (`agent.upgrade: false` turns
it off once the image is built), and renews a ChatGPT login at `auth.openai.com`. The sandbox reaches
what you allow it to; building the image fetches the agent's CLI and the packages your
`install` commands name.

**The MCP log, when you ask for it.** `security.mcp_log` has the proxy log
the agent's calls to remote MCP servers in `~/.cache/agbox/mcp-log/`, readable
by you alone. With `full` it holds arguments and results, masked as well as
can be: treat it as secret.

**The egress log.** With `security.outbound: strict`, the proxy logs each
connection it makes in `~/.cache/agbox/egress-log/`, readable by you alone: the
time, the domain and port, and the bytes each way, never what was sent.

**State on your machine**: approved settings, build inputs, the remotes
pinned with their URLs, outbound lists, and the agent's and git's tokens
outside the macOS Keychain in `~/.config/agbox/`; generated files, the
transfers to and from the clone, and, while a sandbox runs, copies of the
tokens it uses, in `~/.cache/agbox/`; the clone itself in a Docker volume.
agbox writes nothing into the folder but what `agbox init` writes there
(`agbox.yaml`, `agbox.local.yaml`, `.gitignore`, `AGBOX-RULES.md`, the
agents' instruction files), the shared folder `.agbox/shared` with a line for
it in the repository's `info/exclude`, and the `agbox/<branch>` refs `agbox pull`
brings, what you do with them in `agbox git`, and the files of `sandbox.copy`
and the shared folder you choose to store, or have stored by themselves.
`agbox my` makes its own folder, `~/.agbox/my`: those
files, `files/` and a git repository. None of the state holds the contents of a hidden file, except what
your committed history holds in the clone.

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
