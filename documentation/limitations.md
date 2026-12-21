# Limitations

agentic-sandboxes is in beta. This page collects what the sandbox does not
protect against, and what agbox does not do yet, so neither is a surprise.
[CHANGELOG.md](../CHANGELOG.md) records what changed.

## What the sandbox does not protect against

- **What the agent reads, the agent's provider sees.** That is the price of
  using a hosted model at all; agbox only decides what it can read.
- **What the agent sees can leave through what it may reach.** The outbound
  list narrows that to known services (with `security.outbound: open`, to anywhere).
  An allowed domain is still a way out: with GitHub allowed, an agent with
  credentials could push code there, and those may be someone else's (a
  token planted in a page or file it reads). Keep only what you could afford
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
  local range: the gateways, `host.docker.internal` and the local ranges are
  blocked, but a Linux host's public address is the internet as far as the
  sandbox can tell. With `security.outbound: strict` the proxy still decides where it
  may connect; with `security.outbound: open` a service listening on that address can
  be reached.
- **DNS lookups are filtered only with `security.outbound: strict`.** There, the
  sandbox resolves only one-label names (its services and containers) and,
  with `security.host_access`, `host.docker.internal`; the proxy resolves the domains
  it connects to. A program that looks a name up itself instead of using the
  proxy finds nothing. Those one-label lookups still go to Docker's DNS, and
  one it doesn't know may be passed on to your network's DNS server, though
  not to a server of the agent's choosing. With `security.outbound: open`, lookups are
  not filtered, and a determined agent could leak small amounts of data
  through them.
- **Containers it can reach are part of the sandbox.** A container that
  mounts or holds what is hidden from the agent, and that runs code from the
  folder (your app) or reads files on request, can hand it over. agbox warns
  at start when a reachable container mounts a hidden path. List only what the
  agent needs in `sandbox.services`.
- **Code it writes runs elsewhere later.** Your app container, your browser,
  and tests you run on your machine run the agent's changes with your real
  settings. Keep local secrets local-only (a development `.env` with nothing
  worth stealing) and review changes before running them outside the sandbox.
- **A proposal is the agent's word.** What it proposes, and the reason it
  gives, come from an agent that may have read planted instructions. agbox
  limits a proposal to install commands, the base image, services and
  domains, and applies nothing you didn't agree to, but an install command
  runs as root while the image is built, with the whole internet (and
  with any `sandbox.host_values` it names as `$NAME`): read it before
  agreeing, as you would a command you were about to run. A Dockerfile
  outside the folder can't be proposed; one in the folder is the agent's
  and is shown and asked about again before it is built.
- **The folder is writable.** The agent can change or delete any file in it,
  including uncommitted work and git history it can rewrite. Commit and push
  often; git is the recovery path. With `sandbox.workspace: isolated` the
  folder is not mounted: the agent writes its own clone, and only the commits
  you fetch reach your repository, as `agbox/<branch>`.
- **A shared folder is something your machine runs.** Whatever the agent
  writes in a shared folder may run on your machine later: git's hooks and
  config (guarded, see below), but also a `Makefile`, `package.json` scripts,
  `.envrc`, an editor's tasks, or a tool's state such as ww's `.ww`. Review
  before running anything there, or use an isolated workspace, where these
  arrive only in commits you choose to check out.
- **A hidden file is hidden from the moment it matches.** A secret file with a
  name no pattern matches is visible: keep secrets in one hidden folder
  (`secrets/`) and point your app at it. Matches are looked up when the
  sandbox starts, so a secret file created during a session, or one under
  installed code (`node_modules`, `vendor`, `.tox`, `.nox`, Python and conda
  environments, which are not searched), stays visible until the next start;
  a hidden folder covers files created in it later. A hidden file or folder
  moved during a session where no pattern covers it, or left unsearched by a
  `pyvenv.cfg` written beside it, stops the next start
  (agbox remembers each one's device and inode, out of the sandbox's reach),
  but only from the second start with this check on, and not when you change
  `security.hidden` or `security.replace` at the same time (the new settings start a new
  baseline).
- **Git history is not hidden.** A hidden file that was ever committed can be
  read from the repository's history (`git show`, `git log -p`) inside the
  sandbox. Remove it from the history, or keep the repository's `.git`
  out of reach, before letting the agent in.
- **On a case-insensitive disk, long secret file names stop the start.** A
  file can be opened under any spelling of its name there, so agbox covers
  each one: up to 2048 per file and 8192 in all, each a mount made at every
  start. A hidden file whose name has more (`auth.json` has 384, `server.key`
  1152, both covered; `.env.production` 8192: the count doubles with
  each letter, triples for `s` and `k`, which have a Unicode look-alike) is
  refused. Keep such files in a hidden folder, or the project on a
  case-sensitive APFS volume (Disk Utility, "APFS (Case-sensitive)"), where
  one mount covers a file. Case folds that change a name's length (`ß` for
  `ss`) and Unicode normalization are not covered. `agbox.yaml` and
  `agbox.local.yaml` are read-only under their own spelling only: the agent
  can change them as `AGBOX.YAML`, and agbox then asks you to approve the
  change before the next start, as for any other change to them. When agbox
  cannot tell whether the disk ignores case (the check fails for another
  reason than a missing name, e.g. a permission error), it refuses to start.
- **Git can run what the agent wrote until you look.** agbox makes every git
  directory's hooks and config read-only and reports, after each session,
  new settings or hooks that would run a command; but between the end of a
  session and your next look, a git-aware shell prompt in a repository the
  agent created runs its `core.fsmonitor`. Read agbox's warning before you
  `cd` into the folder's subfolders. Repositories under `node_modules` or
  `vendor` are not searched. Two things are only reported, not made
  read-only: `config.worktree` (on a case-insensitive disk it has too many
  spellings) and a `commondir` file the agent adds to a git directory, the
  folder's own included (git then reads config and hooks from where it
  points, so `git status` in the folder itself runs them). The first start
  with this check takes what git runs then as yours. Hook managers whose
  hook code lives in the working tree (husky, pre-commit, lefthook) run
  whatever the agent changed there. None of this applies to an isolated
  workspace, whose git directory is the clone's own and never this
  machine's.
- **Paths of yours in the folder are mounted as they are at start.** agbox
  refuses a `replace` source or `.git` part in the folder that is a link, but Docker follows links when it mounts, so an agent still running in
  another sandbox of the same folder could swap one for a link in the moment
  between that check and the start. A bind mount you add under `compose:` in
  `agbox.local.yaml` with a source in the folder is not checked at all:
  mount from outside the folder.
- **A compose service's build reads its files when it builds.** agbox
  compares a `service:` build's Dockerfile with the approved one just before
  building, but builds from the file on disk, and its context is the
  folder the service names, hidden files included: an agent running in
  another sandbox of the same folder could change it in between. A
  Dockerfile named in `sandbox.image` has neither gap: its approved text is built,
  without the hidden paths. `docker compose config`, which agbox runs to see
  what changed, still reads the folder's compose files and `.env`, though
  never a remote `include:` (git or OCI): agbox's own compose calls turn
  those off, so a compose file that includes one fails to load.
- **iTerm's status key used to stop the agent.** iTerm can send the
  `docker compose run` process signal 29 (SIGINFO on macOS), which some
  Compose versions pass into the container by number, where it is SIGIO. The
  agent now runs as a child of agbox's start-up shell, which ignores it; a
  signal sent to the agent's own process from inside the sandbox still
  reaches it.
- **Keys from your SSH agent can be used while the sandbox runs.** With an
  `ssh:` entry in `auth`, the agent can ask for a signature with the keys
  `git.access` uses at any time, for any host it can reach: the per-remote
  hosts of its ssh configuration choose the key, they don't limit it. If
  your agent asks before each use, that prompt is the check (some agents
  remember an approval for a while; a plain `ssh-agent` doesn't ask at all).
  Use a key limited to the repositories the agent may push to, not your
  personal key.
- **A token covers what its pattern names.** A `git.access` pattern such as
  `git.example.com/team/*` lets the agent fetch and push every repository
  under that path with the token, whether or not the folder has a remote for
  it (one it clones itself, too); a remote's own name covers that
  repository alone. The pins below cover the folder's remotes, not that.
- **A repository is recognised by its host name and path.** An SSH remote
  whose host name differs from the HTTPS one by more than a leading `ssh.`
  or `altssh.` label (`git@ssh-git.example.com:team/app.git` against
  `git.example.com`), or a repository the host serves under an old name
  after a rename, isn't matched to its HTTPS address: a pattern's token for
  that host can then still reach a repository whose remote uses an SSH key.
  Name the credential such a remote gets explicitly, and don't let a token
  pattern overlap repositories you give SSH keys.
- **Remotes are pinned from when you approve them.** Every remote that gets
  a credential is recorded with its URL when you approve the settings, and
  a new or changed one is asked about, the first start included, showing
  where each URL goes (host/path) before the URL. `agbox init` never pins:
  the next start asks. Nor does init approve what git would run: in a
  folder with no approved baseline yet (its first start), that start takes
  what git runs then as yours, as it always has, so a hook an agent left
  under the global settings counts as yours from there.
- **SSH remotes are resolved on your machine at each start.** Every SSH
  remote of the folder, with a credential or not, is resolved with your
  `ssh -G` (an alias's host name, user and port), and the host's lines of
  your `known_hosts` are copied into the sandbox (with strict outbound, for
  hosts it may reach). An agent that moves `.git` aside and writes remotes
  can so learn what an alias it guesses resolves to, and which hosts you
  have connected to.
- **The agent's login can be used while it runs.** By default the login is
  stored in the sandbox, where the agent can read it. With
  `agent.login: host` the token stays out of its reach, but the agent
  can still make API calls with it through agbox's proxy while the sandbox
  runs (that is how it works). The token is also in agbox's state folder on
  your machine, readable by you alone, from a start until no sandbox of the
  folder runs.
- **A remote's git token can be used for its repository while the sandbox
  runs.** The agent never reads it, and the proxy adds it to that
  repository's git requests only (fetch and push over HTTPS), so it can't
  reach another repository or the host's API with it. Within the repository
  it can do whatever the token allows: push to any branch, for one. Branch
  protection on the host's side is the check for that. Git LFS and
  submodules on other URLs don't go through the git port. Remotes are read
  from the folder's git config at each start; the agent can't change that
  file in the sandbox, but could move the whole `.git` folder aside and
  write its own: a remote that would get a credential that way is shown and
  asked about before the next start. A URL that carries a password or a
  token in its user part (`https://user:secret@…`, or a user name that
  looks like a token: very long, or 16 characters or more mixing letters
  and digits) is left alone and never shown: no rewrite, no credential, no pin;
  the secret is in the folder's git config already, readable by the agent.
- **A remote without `.git` catches its siblings.** git sends URLs by prefix,
  so a remote written `…/team/app` also takes `…/team/app-docs` where it
  goes: to the git port (which refuses it) or to its SSH key. agbox warns at
  start with the `git remote set-url` command that adds `.git`.
- **SSH remotes follow your ssh config for their host, not all of it.** An
  alias's host name, user and port are used, and the host's key comes from
  your `known_hosts`; other settings (`ProxyJump`, `IdentityFile`) are not
  carried over. A port other than 22 or 443 needs `agbox allow HOST:PORT`
  with strict outbound. To resolve a remote's host, agbox runs `ssh -G` on
  your machine with the host name from the folder's git config (letters,
  digits, `.`, `_` and `-` only): a `Match exec` in your ssh config runs
  then, with that name.
- **The container shares the host's kernel.** A kernel or container runtime
  vulnerability is outside what agbox can contain; a microVM-based sandbox
  isolates more. With Docker Desktop that kernel is its VM's, so a breakout
  lands in the VM, beside every project's containers, and reaches of your
  machine what Docker Desktop shares with the VM: by default your whole home
  folder (`/Users` on macOS). agbox warns about that at `agbox init` and at
  each start; share only your projects' folders, `~/.cache/agbox`,
  `~/.config/agbox/outbound` and, when agbox mounts your SSH agent, the folder
  of its socket (Settings › Resources › File sharing); a private key file
  in `auth` would need its folder shared too, so keep that key in your SSH
  agent instead. It warns too when
  Docker Desktop is more than 6 months old: the VM's kernel gets its security
  fixes with Docker Desktop's updates.

- **An SSH app's own login, with `agbox enable ssh --app-login`.** The
  Claude desktop app passes its Claude login to the Claude Code it starts in
  the sandbox, where the agent can read it until it expires. `--gateway`
  keeps it out by swapping it on your machine, which depends on how the app
  sends it today; an update of the app could change that. The swap also
  changes any `sk-ant-…` text the app sends, a file it uploads included.
  See [ssh-apps.md](ssh-apps.md).
- **Sessions started with `docker exec` keep the container's capability
  bounding set.** `agbox bash` and SSH apps' sessions start beside the
  agent, not under agbox's entrypoint, which empties that set for the agent.
  The session still runs as the agent with no capabilities, and
  `no-new-privileges` keeps it from gaining any.
- **The gateway's libraries run on your machine.** `agbox enable ssh
  --gateway` fetches paramiko and the libraries it needs (pinned by checksum)
  and runs them as you while an app is connected.

## Not yet

- Other agents (Codex, Cursor CLI, …): one small module each in
  `src/agentic_sandboxes/agents/`.
- Control of a running stack through a filtered Docker API proxy (logs,
  restart; no create, no exec).
- Hidden tokens for MCP servers started in the sandbox (`command:`): only a
  remote server's (`auth:` on its entry) is added by the proxy; the agent can
  read every `agent.mcp` entry, its `headers` and `env` included. Adding a
  token to HTTPS calls as they are would take a certificate authority the
  sandbox trusts, for those hosts only.
- MCP servers that log in in the browser (OAuth), whose callback can't reach
  the sandbox.
- A notification on your machine when the sandbox is refused a domain.
- `agbox check`: warn about secret-looking files that no pattern hides.
- Added projects (`sandbox.projects`) share one agent and one outbound list:
  what it reads in one project can steer it in another. Nothing warns when,
  in shared workspaces, a folder is mounted writable in two running
  sandboxes at once.
- An isolated workspace's first start bundles your whole history, and so
  does the start after the clone lost commits it had (`reset --all`, say);
  later starts send only what is new. `agbox fetch` bundles every branch the
  agent made or committed on, however little changed, and the agent's commits
  ask for a fetch (`agbox-fetch`, at most one every 15 seconds after the last
  ended): a very large repository's branches are bundled and checked again
  each time. Submodules and Git LFS
  files are not set up in the clone (the agent can fetch them where the
  outbound list allows), your `.git/hooks` are not copied into it, and a
  hidden path git doesn't hold appears there as an empty file or folder.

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
