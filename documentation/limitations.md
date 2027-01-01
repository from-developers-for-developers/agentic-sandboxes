# Limitations

agentic-sandboxes is in beta. This page collects what the sandbox does not
protect against, and what agbox does not do yet, so neither is a surprise.
[CHANGELOG.md](../CHANGELOG.md) records what changed.

## What the sandbox does not protect against

- **What the agent reads, the agent's provider sees.** That is the price of
  using a hosted model at all; agbox only decides what it can read.
- **What the agent sees can leave through what it may reach.** The outbound
  list narrows that to known services (with `security.outbound: open`, to anywhere).
  An allowed domain is still a way out, the ones allowed by default included:
  the list limits where connections go, not what they carry. It doesn't take
  a credential of yours: a page or file the agent reads can plant someone
  else's token or API key, with which it could push code to their repository
  on `github.com`, `gitlab.com` or `bitbucket.org`, publish it on `npmjs.org`,
  or send it to their account at `anthropic.com`. agbox's token ports drop
  the credentials the agent sends, but a connection of its own through the
  proxy is encrypted, and nothing in it is seen or dropped.
  `agbox egress-log` shows how much went where, afterwards: it can give a leak
  away, not stop one. Keep only what you could afford
  to lose inside: hide secrets, give it a repository-scoped key, and don't
  sign it in to services it doesn't need.
- **The proxy checks the name a TLS connection asks for, not what is sent in
  it.** A handshake for another site than the one allowed is refused, but the
  site named inside the encrypted request is not seen: a shared server (a CDN)
  that serves whatever that names could be asked for another of its sites.
  Clients that hide the handshake's name (Encrypted Client Hello), and TLS
  to a bare IP address on port 443, are refused. Only port 443 is checked:
  on port 22, 80 or a port added with `agbox allow DOMAIN:PORT` the server
  speaks first or the traffic needn't be TLS, so the connection is let through
  to the allowed domain without looking at it.
- **A Linux host's own addresses are reachable** where they are not in a
  local range: the gateways, `host.docker.internal` (but the ports of
  `security.host_ports`) and the local ranges are blocked, but a Linux host's public address is the internet as far as the
  sandbox can tell. With `security.outbound: strict` the proxy still decides where it
  may connect; with `security.outbound: open` a service listening on that address can
  be reached.
- **DNS lookups are filtered only with `security.outbound: strict`.** There, the
  sandbox resolves only one-label names (its services and containers) and,
  with `security.host_ports`, `host.docker.internal`; the proxy resolves the domains
  it connects to. A program that looks a name up itself instead of using the
  proxy finds nothing. Those one-label lookups still go to Docker's DNS, and
  one it doesn't know may be passed on to your network's DNS server, though
  not to a server of the agent's choosing. With `security.outbound: open`, lookups are
  not filtered, and a determined agent could leak small amounts of data
  through them.
- **Containers it can reach are part of the sandbox.** A container that
  mounts or holds what is hidden from the agent, and that runs code from the
  folder (your app) or reads files on request, can hand it over. agbox warns
  at start when a reachable container mounts a hidden path or the folder
  itself, which holds files the clone never gets. List only what the
  agent needs in `sandbox.services`.
- **Code it writes runs elsewhere later.** Your app container, your browser,
  and tests you run on your machine run the agent's changes with your real
  settings. Keep local secrets local-only (a development `.env` with nothing
  worth stealing) and review changes before running them outside the sandbox.
- **A proposal is the agent's word.** What it proposes, and the reason it
  gives, come from an agent that may have read planted instructions. agbox
  limits a proposal to install and setup commands, the base image, services
  and domains, and applies nothing you didn't agree to, but an install command
  runs as root while the image is built, with the whole internet (and
  with any `sandbox.host_values` it names as `$NAME`): read it before
  agreeing, as you would a command you were about to run. A Dockerfile
  outside the folder can't be proposed; one in the folder is shown and
  asked about again before it is built. The hosts it suggests come from the
  project's files, which others may have written: each one you agree to can
  receive what the agent reads.
- **Leaving the setup to the agent trusts your reading of its proposal
  more.** In that run (see
  [configuration.md](configuration.md#letting-the-agent-set-it-up)) it may
  propose MCP servers, files to copy in and where tokens go. An MCP server it
  names runs in the sandbox or gets what the agent sends it; a token you give
  can be used for all it allows at its host. A file for `sandbox.copy` is one
  the agent has not seen, whose name it knows from the project: agbox can't
  tell whether it holds a secret. The agent reads the project before you
  chose anything but the defaults: a secret in a file not named like one, or
  in git's history, is read.
- **`sandbox.setup` is no protection.** Its commands run with the agent's
  rights, on files the agent can change, dependencies' install scripts
  included, and the record of when they last ran is in the clone: the agent
  can have them skipped or run again. They run on every start that needs
  them, before you type anything, so what they download runs unasked, as it
  would for `npm ci` in the session. Dependency files they read but agbox
  doesn't know (see [configuration.md](configuration.md#setting-the-project-up-sandboxsetup))
  don't make them run again.
- **The clone is the agent's.** The agent can change or delete any file in
  its clone, uncommitted work and history included. Your folder is not
  mounted: only the commits you fetch reach your repository, as
  `agbox/<branch>`, and only when you switch to or merge them do its files
  reach your working tree. Hook managers whose hook code lives in the
  working tree (husky, pre-commit, lefthook) run what such a commit holds.
  `agbox git` runs no hook when it checks a branch out or takes it, but later
  git commands of yours do. A git filter you configured yourself with a command
  from the working tree runs as with any checkout.
- **Your commits reach a running session within seconds.** On any branch, a
  secret included: once in, it is in the clone's history.
- **What you store with `agbox pull` is the agent's work.** The new and
  changed files of `sandbox.copy` and `.agbox/shared` you leave checked are written into your
  folder, where no git diff shows them later. agbox leaves out hidden files,
  links, `.git` folders and its own settings, and makes none executable, but
  doesn't judge what they say: look at a script, a page or an agent's
  instruction file before something here opens it.
  In your personal sandbox (`agbox my`) the same list opens by itself when a
  session ends in a terminal, new and changed files checked: enter stores
  them, ctrl-c none.
- **A hidden file is hidden from the moment it matches.** A secret file with a
  name no pattern matches is visible: keep secrets in one hidden folder
  (`secrets/`) and point your app at it. Matches are found with git among
  the files of the commit checked out where you started agbox, when the
  sandbox starts: a file the agent creates or checks out later at a path no
  match covered is visible, and one under installed code (`node_modules`,
  `vendor`, `.tox`, `.nox`, Python and conda environments, which are not
  searched) stays visible; a hidden folder covers files created in it later.
  Letter case is ignored: `.env` hides a committed `.ENV` too. An untracked
  file never reaches the clone, except through `sandbox.copy`, the shared
  folder or once you stage it; those and your uncommitted work leave out what `hidden`
  matches.
- **Git history is not hidden.** A hidden file that was ever committed can be
  read from the repository's history (`git show`, `git log -p`) inside the
  sandbox's clone, which holds your branches' whole history. Remove it from
  the history before letting the agent in.
- **`sandbox.shared: live` stores the agent's files unasked.** Off by default.
  Only in the shared folder, only regular files, never executable, never
  through a link or over a file you changed, and on macOS marked as
  downloaded; but what is in them nobody checked. A document can carry a
  macro, a page a script, a text instructions for another agent. The size is
  limited, the number of files is not. Programs that
  watch folders (indexers, previews) read them as they arrive. And what you
  put there the agent can read within seconds: no secrets.
- **`sandbox.folders` with `from` shows a live folder.** It is checked for
  hidden files, git directories and sockets at the start only: one that
  appears there during a session is readable. The sandbox's own folders are
  written by the agent and stay on your machine: open what is in them as you
  would a stranger's file. What is in the way of their mount is moved aside
  right before a start; another session of the same sandbox, running at that
  moment, could still put a link there.
- **Folders you mount are yours.** `sandbox.mounts` in `agbox.local.yaml`
  is not checked against `hidden`: what it mounts, the agent reads. agbox
  refuses your home itself, the folders of keys and credentials it knows
  (`~/.ssh`, `~/.config`, `~/.aws`, ...), system folders, Docker's socket
  and the folders it clones, but not a secret elsewhere: mount nothing
  secret. A socket inside a mounted folder can be connected to on Linux,
  read-only mount or not.
- **A compose service's build reads its files when it builds.** agbox
  compares a `service:` build's Dockerfile with the approved one just before
  building, but builds from the file on disk, and its context is the
  folder the service names, hidden files included. A Dockerfile named in
  `sandbox.image` has neither gap: its approved text is built, without the
  hidden paths of your folder. `docker compose config`, which agbox runs to see
  what changed, still reads the folder's compose files and `.env`, though
  never a remote `include:` (git or OCI): agbox's own compose calls turn
  those off, so a compose file that includes one fails to load.
- **iTerm's status key used to stop the agent.** iTerm can send the
  `docker compose run` process signal 29 (SIGINFO on macOS), which some
  Compose versions pass into the container by number, where it is SIGIO. The
  agent now runs as a child of agbox's start-up shell, which ignores it; a
  signal sent to the agent's own process from inside the sandbox still
  reaches it.
- **A token reaches its remote's repository, by host name and path.** The
  proxy adds it to the git requests of each repository a remote given the
  token points to, and no other; a repository the host serves under another
  name too (an old one after a rename) is another path to the proxy, and
  gets no token.
- **Remotes are pinned from when you approve them.** Every remote that gets
  a token is recorded with its URL when you approve the settings, and
  a new or changed one is asked about, the first start included, showing
  where each URL goes (host/path) before the URL. `agbox init` never pins:
  the next start asks.
- **SSH remotes are resolved on your machine at each start.** Every SSH
  remote of the folder, with a token or not, is resolved with your `ssh -G`
  (an alias's host name), to name its repository over HTTPS.
- **The agent's login can be used while it runs.** The token or API key
  stays on your machine and out of the agent's reach, but the agent can
  still make API calls with it through agbox's proxy while the sandbox runs
  (that is how it works), to the API's message and model paths only. The
  token is also in agbox's state folder on your machine, readable by you
  alone, from a start until no sandbox of the folder runs. A login the agent
  makes itself in the sandbox (Claude Code's `/login`) is kept there, where
  it can read it; agbox names one at each start.
- **Codex's ChatGPT login is used for the calls agbox lists.** The proxy adds
  it to those Codex's work needs alone, but Codex can use your plan with them
  while it runs. What the service answers (your account's id, plan and usage)
  the agent can read. The access token in the proxy opens your whole account
  until it ends; what renews it stays on your machine. A workspace whose
  ChatGPT is served from another host than `chatgpt.com` isn't supported. For
  a short while, the container of `agbox token setup codex` holds the whole
  login; if agbox is killed then, remove it (`docker rm -f`, its name starts
  with `agbox-token-setup-`).
- **The folder can add to a Codex MCP server of the same name.** With
  `agent.mcp.codex`, Codex starts only the servers listed there, each with the
  command and arguments, or the URL, you gave. But a server of the same name
  in the folder's `.codex/config.toml`, which the agent can edit, adds the keys
  yours leaves out (a variable, say). It gives the sandbox nothing more: such a
  server runs in it as the agent does, behind the same firewall and proxy.
- **`agbox token setup` runs the agent's CLI with Docker's network.** The throwaway
  container that runs `claude setup-token` mounts nothing of your machine
  and has no capabilities, but it has no firewall or proxy, so it reaches
  what Docker's default network does while you sign in. Its image is agbox's
  own (the default base, its base tools and the agent's CLI, never a folder's
  image or `sandbox.install`): what that holds sees the token it prints.
- **The MCP log covers calls to the servers it can, and no more.**
  `security.mcp_log` doesn't see the servers started in the sandbox
  (`command:`), `type: sse` ones, those of a compose service or a port, those
  of a `.mcp.json` or `.codex/config.toml` when `agent.mcp` doesn't list the
  agent, or connectors that run on the agent's provider's side. An agent can also call an allowed
  domain itself, past its MCP servers, with any credential it can read; one
  given with `auth:` it can't, so that server's calls with that token are
  all logged. A server that redirects is logged up to the redirect: give its
  final URL. A call under way when the sandbox stops, and what a server sends
  on its own stream (`GET`), are not logged or by size alone. An agent can
  fill a session's log (64 MiB), which its last line then says.
- **The egress log counts bytes, and only the proxy's.** It exists with
  `security.outbound: strict` alone, and holds each connection's destination
  and size, never what was sent: a small leak looks like any other request,
  and one to the agent's own API like its ordinary work. What doesn't go
  through the proxy's connections is not in it: a service of
  `sandbox.services` or a port of `security.host_ports` reached directly, and
  DNS lookups. What a connection sends in the seconds before
  the sandbox stops may be missing from its count. An agent can fill a
  session's log (64 MiB) with connections, which `agbox egress-log` then says,
  and enough large logs push out older ones.
- **Masking in a `full` MCP log is best effort.** It goes by names and known
  formats: a secret in plain words, or personal data, stays. The log is a
  second copy of what the agent exchanged: use `short` unless you need the
  contents, and `agbox mcp-log --clear` after.
- **A remote's git token can be used for its repository while the sandbox
  runs.** The agent never reads it, and the proxy adds it to that
  repository's git requests only (fetch and push over HTTPS), so it can't
  reach another repository or the host's API with it. Within the repository
  it can do whatever the token allows: push to any branch, for one. Branch
  protection on the host's side is the check for that. Git LFS and
  submodules on other URLs don't go through the git port. Remotes are read
  from your repository's git config at each start, which nothing in the
  sandbox writes; a new or changed remote that gets a token is shown
  and asked about before the start. A URL that carries a password or a
  token in its user part (`https://user:secret@…`, or a user name that
  looks like a token: very long, or 16 characters or more mixing letters
  and digits) is left alone and never shown: no rewrite, no credential, no
  pin, and the clone doesn't get that remote.
- **A command-line tool's token can do all it allows while the sandbox runs.**
  With `security.api_tokens` the agent never reads the token, but any of its
  requests to that host gets it: `methods` and `paths` narrow a REST API, not
  GraphQL, nor a server that takes another method from a `POST`'s body or query
  (`_method=delete`), and a token for every repository of yours works on every
  one. A host that sends back the headers it got, or gives out new tokens (an API
  endpoint that makes one), would hand the agent a credential: give a token
  that can't make others. The proxy sees these hosts' requests in the clear;
  it keeps nothing of them but their size in the egress log.
- **A login the proxy completes is the agent's to use.** With
  `security.inject` the agent never gets the password or the 2FA secret, but
  the session the site answers with is its own: it can do all that account
  can, a change of password or of 2FA included if the site allows it. A
  secret the site sends back is starred out only as it is or as a page, a URL
  or JSON writes it; a site that changes it otherwise (encodes, splits,
  compresses against the request) would show it, as would one of under 6
  characters or a 2FA code. Passwords made for new users (`{created}`) come from
  one master secret: whoever has it has them all, and a name used on two sites
  has the same password on both. Only the last 200 used since the start are
  starred out: a site that repeats an older one shows it to the agent. The stars are as many as the secret's characters,
  and the end of a part of an answer that may begin a secret waits for the
  next part: on a site that repeats what it is sent, and slowly, an agent
  could time its guesses. The secrets are in the
  proxy's memory, in the agent's container, under a user the agent can't read.
- **A mailbox the agent can read is a key to other accounts.** With a rule for
  `imaps://` in `security.inject` the agent gets neither the password nor a
  way to change the mailbox, but it reads every mail in the folders
  `security.limits` lists, or in all without a limit: links that reset a
  password or sign in included. Instructions in a mail reach it too.
- **A read-only site is as read-only as its `GET`s.** `security.limits` has
  the proxy refuse other methods, but for the exceptions you name, which take
  any body; a site that changes something on a `GET` still does, data can
  leave in an address, and a server that answers for the site under another
  allowed name is reached through that name unlimited. Pushes to a remote
  `git.access` gives a token go on as that setting says.
- **Git reaches remotes over HTTPS only.** Every SSH remote is
  rewritten to HTTPS, so a host that serves a repository over SSH alone
  (a server of your own without HTTPS) can't be fetched from or pushed to in
  the sandbox; neither your SSH keys nor your SSH agent reach it. An SSH
  remote whose URL names a port (`ssh://git@host:7999/…`, Bitbucket
  Server's) is not rewritten, since its HTTPS address can't be told from
  it, and gets no token: point it at its HTTPS address.
- **A remote without `.git` catches its siblings.** git sends URLs by prefix,
  so a remote written `…/team/app` also takes `…/team/app-docs` where it
  goes: to the git port, which refuses it. agbox warns at start with the
  `git remote set-url` command that adds `.git`.
- **SSH remotes follow your ssh config for their host name alone.** An
  alias's host name is the HTTPS host (without an SSH-only label such as
  `ssh.`); its user, port and other settings (`ProxyJump`) don't matter
  over HTTPS. To resolve a remote's host, agbox runs `ssh -G` on your machine
  with the host name from the folder's git config (letters, digits, `.`, `_`
  and `-` only): a `Match exec` in your ssh config runs then, with that
  name.
- **The container shares the host's kernel.** A kernel or container runtime
  vulnerability is outside what agbox can contain; a microVM-based sandbox
  isolates more. With Docker Desktop that kernel is its VM's, so a breakout
  lands in the VM, beside every project's containers, and reaches of your
  machine what Docker Desktop shares with the VM: by default your whole home
  folder (`/Users` on macOS). agbox warns about that at `agbox init` and at
  each start; share only your projects' folders, `~/.cache/agbox` and
  `~/.config/agbox/outbound` (Settings › Resources › File sharing). It warns
  too when
  Docker Desktop is more than 6 months old: the VM's kernel gets its security
  fixes with Docker Desktop's updates.

- **An SSH app's own login, with `agbox enable ssh --app-login`.** The
  Claude desktop app passes its Claude login to the Claude Code it starts in
  the sandbox, where the agent can read it until it expires (the agent's
  calls still go through the proxy with your stored token). `--gateway`
  keeps it out by swapping it on your machine, which depends on how the app
  sends it today; an update of the app could change that. The swap also
  changes any `sk-ant-…` text the app sends, a file it uploads included.
  See [ssh-apps.md](ssh-apps.md).
- **A login you give Codex's server from its desktop app.** The app uses the
  sandbox's login file, which holds no secret, but signing in from the app
  while it is connected could put a real login in the sandbox, in either mode.
  See [ssh-apps.md](ssh-apps.md#codexs-app).
- **Sessions started with `docker exec` keep the container's capability
  bounding set.** `agbox bash` and SSH apps' sessions start beside the
  agent, not under agbox's entrypoint, which empties that set for the agent.
  The session still runs as the agent with no capabilities, and
  `no-new-privileges` keeps it from gaining any.
- **The gateway's libraries run on your machine.** `agbox enable ssh
  --gateway` fetches paramiko and the libraries it needs (pinned by checksum)
  and runs them as you while an app is connected.

## Not yet

- For Codex: its ChatGPT apps and plugins, and its desktop app's tools on your
  machine ([ssh-apps.md](ssh-apps.md#codexs-app)).
- Other agents (Cursor CLI, …): one small module each in
  `src/agentic_sandboxes/agents/`.
- Control of a running stack through a filtered Docker API proxy (logs,
  restart; no create, no exec).
- Hidden tokens for MCP servers started in the sandbox (`command:`): only a
  remote server's (`auth:` on its entry) is added by the proxy; the agent can
  read every `agent.mcp` entry, its `headers` and `env` included. One that
  calls its API through `HTTPS_PROXY` can use `security.api_tokens`.
- Command-line tools whose login isn't a fixed token in a header: request
  signing (`aws`), OAuth logins that refresh (`gcloud`), or several hosts
  behind one pattern.
- MCP servers that log in in the browser (OAuth), whose callback can't reach
  the sandbox.
- A notification on your machine when the sandbox is refused a domain.
- `agbox check`: warn about secret-looking files that no pattern hides.
- Added projects (`sandbox.projects`) share one agent and one outbound list:
  what it reads in one project can steer it in another.
- The clone's first start bundles your whole history, and so
  does the start after the clone lost commits it had (`reset --all`, say);
  later starts send only what is new. `agbox pull` bundles every branch the
  agent made or committed on, however little changed, and the agent's commits
  ask for a fetch (`agbox-fetch`, at most one every 15 seconds after the last
  ended): a very large repository's branches are bundled and checked again
  each time. Submodules and Git LFS
  files are not set up in the clone (the agent can fetch them where the
  outbound list allows), your `.git/hooks` are not copied into it, and a
  replaced path git doesn't hold appears there as an empty file. Your
  uncommitted work reaches the clone only while the agent hasn't changed its
  branch since the last start (no commit, no change in the working tree);
  otherwise it stays out until the agent's changes are committed and the
  branch is yours again, and agbox says so at each start. Untracked files
  stay out until you stage them, and so does all of it above 256 MiB.

## Platforms

agbox supports Python 3.10 and newer on macOS and Linux. Sandbox images must
be based on Debian/Ubuntu (apt) or Alpine (apk), whose packages provide
Python 3.7 or newer for agbox's proxy and start-up. Native Windows is not
supported.

## Distribution and versioning

agbox is published to PyPI as `agentic-sandboxes`, as betas, `0.1.0b1` and
on, built from `main`. There is no stable release yet and no formal
compatibility guarantee: `agbox.yaml` keys and commands may still change
between releases. A change that needs you to act is marked "Breaking:" in
[CHANGELOG.md](../CHANGELOG.md), and an unknown key in `agbox.yaml` is refused
with a message rather than ignored.
