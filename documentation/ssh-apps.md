# Apps that work over SSH

The Claude desktop app's Code tab can run Claude Code on an SSH host, and
[Codex's desktop app](#codexs-app) can run Codex on one. With
`agbox enable ssh`, a folder's sandbox is such a host: the app works in the
folder, and the sandbox keeps everything it keeps in a terminal session
(its own clone of the folder's repository, filled before it starts, hidden
and replaced files, the outbound list, git tokens through agbox's proxy,
agbox's skills). `agbox stop` fetches the agent's branches, as the end of a
terminal session does.

```console
agbox enable ssh --gateway      # or --app-login; without either it asks
agbox: SSH apps reach this folder as `agbox-my-app` (gateway)
```

In Claude's app: Code, environment, SSH, host `agbox-my-app`, folder the folder's
path. The app's SSH setting must be OpenSSH (its built-in one doesn't read
`~/.ssh/config`). The first connection builds the image and starts the
sandbox; it keeps running between connections until `agbox stop`.
`agbox disable ssh` stops it and removes the name, and forgets the names of
folders that were moved or deleted since (not those on a drive under
`/Volumes`, `/media` or `/mnt` that is only unmounted).

The app works with the folder's default agent (the first of `agent.use`):
Claude's app needs Claude Code there, Codex's needs Codex.

## Codex's app

```console
agbox enable ssh
agbox: SSH apps reach this folder as `agbox-my-app`
```

In the app: Settings, Connections, turn on (or type) the host `agbox-my-app`,
then add the project by the folder's full path (the one `agbox enable ssh`
prints) and start the chat in it. A chat started without a project opens in
the sandbox's home folder, `/home/agent`: it is in the sandbox too, but not in
your project, and files made there don't reach your folder.

The first connection builds the image and may take longer than the app waits:
start it with `ssh agbox-my-app true` in a terminal, or connect again when it
is done.

There is no mode to choose in a folder that uses Codex alone. The app starts
the sandbox's own Codex as a server (`codex app-server`) and uses the login it
finds there, which is agbox's file without a secret in it; the proxy adds your
stored login (`agbox token setup codex`), as in a terminal session. In a folder
that also uses Claude Code, `agbox enable ssh` asks, for Claude's app. If a
folder enabled without the question later starts Claude Code, connections are
refused until you run `agbox enable ssh` again and choose.

- **The login is renewed by connections.** A ChatGPT login's access token ends
  after some days. Each connection gives the sandbox the current one and renews
  it while it lasts; an agent working on with no app connected stops reaching
  OpenAI once its token ends, until the next connection.
- **The app's tools on your machine stay out.** The app asks ssh for a tunnel
  from the sandbox back to itself, for the tools it offers there. agbox's ssh
  settings drop it: what runs in the sandbox can't reach your machine that way,
  and the agent doesn't have those tools.
- **The server runs until `agbox stop`**, in between connections too.
- **Don't sign in from the app** while it is connected to a sandbox. Codex's
  server takes a login an app sends it, and would keep it in the sandbox, where
  the agent can read it. To sign in again, run `agbox token setup codex` on
  your machine; `agbox enable ssh` says so too. No report says the app does that by itself, and
  `--gateway` couldn't tell: it recognises Claude's logins only.

What is known so far: the app was tried with a sandbox on a Mac (Codex 0.180.0
in the sandbox): it connected, answered with the login there and ran commands
in the project's folder. How Codex's server behaves was also read in its
source. The app's own source isn't public, so an update of either could change
how they work together.

## Three ways to use agbox

This choice is about Claude's app.

| | Terminal only | `--app-login` | `--gateway` |
| --- | --- | --- | --- |
| Extra Python packages | none | none | paramiko and its libraries, fetched when you choose it |
| Added to the image | nothing | OpenSSH's server | OpenSSH's server (for SFTP) |
| The app's Claude login, readable by the agent | — | yes, until it expires | no |

**`--app-login`**: the app's connection ends in sshd inside the sandbox,
started for each connection with `docker exec`, as the agent user, with no
port open. The app passes its own Claude login to the Claude Code it starts
there, so the agent can read it, and could send it anywhere it may connect,
until it expires. The managed settings point the agent at agbox's proxy and
your stored token (`agbox token set`) is used instead, but the app's login
is still there.

**`--gateway`**: the app's connection ends on this machine, in agbox, which
speaks SSH over the pipe ssh gives it. Each session goes into the sandbox
with `docker exec`, and everything the app sends on the way, its command and
its data, passes through a filter that swaps the app's Claude login for the
agent's placeholder, of the same length. The app's login never enters the
sandbox; agbox's proxy there adds your stored token, as in a terminal
session. Sessions are commands, SFTP and a shell without a terminal (use
`agbox bash` for one); port, agent and X11 forwarding are refused.

## What is written on your machine

- `~/.ssh/config`: one `Include` line at the top (with a comment), so that
  agbox's settings come before any `Host *` of yours: ssh takes the first
  value it finds. A link to your dotfiles stays a link. The last
  `agbox disable ssh` removes it.
- `~/.config/agbox/ssh/` (only you can read it): the included file, with
  one block for each enabled name (`Host agbox-my-app`, never a wildcard,
  so none of your hosts is caught by it); the names and their folders
  (`hosts.json`); a lock file; with `--app-login`, the key your ssh logs in
  with to the sandbox's sshd; with `--gateway`, the gateway's host key. Both
  keys are made at `agbox enable ssh`. A `hosts.json` agbox can't read is
  never overwritten: `agbox enable ssh` stops and says so. The last
  `agbox disable ssh` leaves the keys and an empty `hosts.json`; delete the
  folder to remove them.
- In the folder's state (under `~/.cache/agbox/folders/`): a copy of the
  public key for the sandbox's sshd (`--app-login`), the record of the
  running sandbox's start (`ssh-started-*`, a hash; `ssh-checked-*`), and
  the last start's output (`ssh-start.log`). They are left out of the image's
  build context, as the token copies are. The folder's locks are beside it,
  in `~/.cache/agbox/locks/`, so `agbox reset` never removes one in use.
- With `--gateway`: the libraries, in `~/.local/share/agbox/ssh-libs/`.

The block makes ssh start agbox for every connection (`python -I -c …
ssh-connect NAME`, by the path of the Python agbox runs on) and talk to it
over a pipe. `-I` keeps Python from importing anything from the folder ssh
was started in or from `PYTHON*` variables. An app started from the Dock has
no shell profile, so what `agbox enable ssh` found is written into the
host's block, and kept for it in `hosts.json`: Docker's folder (first on
PATH), and `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`,
`DOCKER_HOST`, `DOCKER_CONTEXT` and `DOCKER_CONFIG` where they are set. A
`DOCKER_HOST` with a password in it is refused (use a Docker context). Run
`agbox enable ssh` in the folder again after
changing one of them, moving agbox or Docker, or an upgrade that moves the
Python agbox runs on (Homebrew's, pyenv's): ssh can't start a Python that is
gone. A path ssh would read wrongly (with quotes, a backslash, a line break;
in the included file's, also `*?[`, `%` or `${`) is refused, and ssh reads
agbox's file (`ssh -G`) before the `Include` goes in, so a file it can't
read never replaces one in use.

Nothing listens on a port, so nothing else on your machine, and nothing in a
sandbox, can connect. Your SSH agent is never offered (`IdentityAgent
none`), nothing is forwarded (`ForwardAgent no`, `ClearAllForwardings yes`),
and a `RemoteCommand` or `RequestTTY` of your `Host *` is overridden. An
`IdentityFile` of your `Host *` still adds to agbox's (ssh collects them):
it is offered only if agbox's key is refused, which doesn't happen. There is
no host key to check: the connection never leaves this machine.

## The gateway's libraries

`--gateway` needs an SSH server, which Python doesn't have, so agbox uses
paramiko, and with it cryptography, bcrypt, PyNaCl, cffi, pycparser and
invoke. A plain agbox install doesn't include them. The first
`agbox enable ssh --gateway` names them and asks before fetching; pip then
installs exactly the versions listed in `assets/ssh-requirements.txt`, each
file checked against its SHA-256 (any other file is refused), wheels only, so
none of them runs code while installing; pip itself runs isolated (`-I`,
`--isolated`: no `pip.conf` or `PIP_*` of yours), away from the folder. It
must be the pip of the Python agbox runs on: an agbox installed with `uv tool
install` has none, so `--gateway` needs agbox installed with pip or pipx.
They go into a folder of their own, which only the gateway imports (agbox
otherwise only checks they are there), marked with the list they were
fetched by: when a new agbox
release moves the versions, the gateway refuses until
`agbox enable ssh --gateway` fetches them again. Delete the folder to remove
them.

They run on your machine, as you, while an app is connected, like agbox
itself: a compromised release of one of them could do what you can. Pinning
by checksum means a release published later is never picked up by itself.

## Starting, stopping, approving

The sandbox for SSH apps is started by the first connection, with every check
of a terminal start. A question it would ask in a terminal (changed settings,
a new git hook, a missing token) can't be asked there: the connection fails,
and the app shows agbox's message. Run `agbox approve` (or start `agbox` once)
in a terminal, then connect again.

A running sandbox is used only while it is set up and still what a start
would give. Each connection (at most every 30 seconds) asks the questions of
a start again: a change to approve (settings, a git hook, build files)
refuses until `agbox approve`. Then, if what the sandbox started from
changed (agbox.yaml, agbox.local.yaml, your global agbox.yaml, the mode,
agbox's version, a token it was given: `agbox token set`, `agbox auth set`,
or the key your ssh logs in with), or its image is out of date or was
rebuilt since, the connection is refused with `run agbox stop`. A rotated
or revoked token never stays in use. A ChatGPT login renewed by agbox, or
signed in again to the same account, doesn't count as changed: the running
sandbox is given the new one. A 1Password token (`token: "op://…"`)
is read at the start only: the check compares its reference, so a
connection never asks 1Password to approve, and a value changed in 1Password
is used from the next start (`agbox stop`, then connect again). Nothing is built during that check; the next start does
it. What the agent makes in the folder (a clone, a new `.env`) is no
settings change: like a terminal session, the running sandbox keeps what it
started with, and the next start covers it.

A start goes on to its end even when the app gives up waiting (a first start
builds the image), so the next connection finds it ready; its output goes
on into `ssh-start.log`. A start that fails or never comes up, for whatever
reason, is removed, with the tokens it was given. One start at a time:
`agbox stop`, `agbox disable ssh`, a change of mode and `agbox reset` wait for
a start under way, and say which process they wait for. A terminal session
ending never removes the tokens a start has written but not mounted yet.

`agbox stop` stops it, then says what the session left for git to run on
your machine (a hook in a new repository), as a terminal session's end does,
and removes the tokens copied for it.
The self-check at a folder's first start, and the proposals the agent makes
for its sandbox, belong to a terminal session and aren't part of this path.

## Limits

- The gateway follows how the app sends its login today (inside its own
  helper protocol, as a token starting with `sk-ant-`). An update of the app
  could change that: the login would then reach the sandbox, as with
  `--app-login`. After updating the app, check that the agent's
  `CLAUDE_CODE_OAUTH_TOKEN` is the placeholder (`agbox bash`, then
  `tr '\0' '\n' < /proc/$(pgrep -f ccd-cli | head -1)/environ | grep -c agbox-placeholder`).
- The gateway recognises the login only as plain text: encoded (base64,
  escaped, split by the app's own framing into pieces that aren't
  contiguous) it would pass. At most its fixed prefix `sk-ant-` passes
  before a swap, which is no secret.
- The swap applies to everything the app sends, not just its login: a file
  the app uploads (SFTP) or text it passes that holds `sk-ant-` followed by
  token characters (an example key in a test, a bundle) arrives with the
  placeholder in its place, silently.
- With `--gateway`, each session runs in a process group of its own in the
  sandbox, stopped (TERM, then KILL) when the app closes its channel or the
  connection ends, however it ends; a process that left the group itself (`setsid`) runs on
  until `agbox stop`. With `--app-login`, sshd ends its session, but a
  process started in the background (`nohup`, `setsid`) may keep running
  until `agbox stop`.
- Sessions started with `docker exec` keep the container's capability
  bounding set, as `agbox bash` does; the agent still has no capabilities and
  `no-new-privileges` keeps it from gaining any (see
  [limitations](limitations.md)).
