# Python and architecture rules for agents

Purpose: keep agbox understandable, safe to rely on, and conventional Python.
Apply these rules to the requested change. They are engineering guidance, not
authorization for a repository-wide rewrite or removal of supported behavior.
Explicit user instructions and the repository's workflow instructions remain
authoritative.

## 1. Understand the contract before editing

- Trace the relevant settings, generated files, container start and tests.
  Read the nearest documentation, but verify claims against code.
- State the observable behavior being changed and the invariants that must
  remain true. Distinguish a defect, a compatibility requirement, and a
  preference.
- Preserve unrelated work. Do not bundle speculative features or broad
  cleanup into a focused fix.

## 2. Keep the sandbox boundary intact

These hold after every change; a change that weakens one says so, in the
changelog and in [limitations.md](limitations.md):

- The agent works in a clone of the folder's repository, in a Docker volume,
  and sees nothing else of the host: no folder of it mounted (only
  agbox's read-only files, the rules file and the folders
  `sandbox.mounts` lists, read-only, each refused when it is a link, your
  home or above it, a folder of keys and credentials agbox knows, a system
  folder, a socket, agbox's own or Docker's, or in or holding a folder the
  sandbox clones, comparing real paths with letter case ignored; and
  writable ones of agbox's own: the agent's proposal and, where the agent
  can't reach them, the proxy's logs, the egress log with `outbound: strict`
  and the MCP log with `security.mcp_log`, and the sandbox's own folders of
  `sandbox.folders`, each made by agbox in its data and never an existing one;
  with `from`, a folder of the project, read-only, refused when it is or goes
  through a link, or holds a git directory, a socket or anything hidden or
  replaced), no home
  folder, no host credentials, no Docker socket.
  agbox writes the sandbox's compose file itself: no setting passes Docker
  Compose through. `agent.env` never enters the container's environment: it
  goes into the agent's managed settings and to `sandbox.setup`'s commands
  (run as the agent's user), so only the agent's process, what it runs and
  those see it, never root's set-up or the proxy (an agent without
  managed settings' environment can't be given it); and it refuses every
  name agbox sets or that steers the proxy, git, ssh, the agent's login or
  how programs load their code. Only commits cross, and your uncommitted
  work going in: yours go in as a git bundle and a patch git makes on the
  host and `git apply` applies in the clone, the agent's come out as `agbox/<branch>` refs, every object
  checked by git; nothing the agent writes reaches the folder, its git
  config or hooks, but for files of `sandbox.copy` and the shared folder you agree to store in
  `agbox pull`, or of the shared folder with `sandbox.shared: live` in
  `agbox.local.yaml` (stored there unasked: regular files alone, never
  executable, no dotted name, none replacing what you changed), or in the same list when a session of your personal sandbox
  (`agbox my`) ends (never a hidden one, one in a git directory, a link or agbox's
  own, and nothing the sandbox can ask for), and for a branch you check out or
  take with a key in `agbox git`: the commit you were shown, none of the
  repository's hooks run, your branches only fast-forwarded. Every folder the sandbox clones is the top of a git
  repository with a commit, or the sandbox does not start. A folder of
  repositories (not one itself, with projects) is not cloned or mounted at
  all, but for its rules file; its `hidden` applies in each project, matched
  from it too.
- What `hidden` matches is never readable at its path in the clone, by the
  agent or through a mount agbox adds: the files of the commit checked out
  where agbox started (found with git; letter case ignored, so `.env`
  covers `.ENV` too) are covered, and `sandbox.copy` and the uncommitted
  work's patch leave out what `hidden` matches or `replace` covers. A build from your own Dockerfile gets no hidden or
  replaced path of the folder on this machine either. A file ever committed
  is in the clone's history: `hidden` covers paths, not history.
- A project added to the sandbox (`sandbox.projects`) gets every protection
  the main folder gets, worked out from its own folder, and its own
  settings can only add to them; they are approved with the main settings.
  Each is a clone of its own, whose branches come out only under the main
  sandbox's prefix.
- Nothing the agent can write decides what the sandbox may do. What it
  commits (the clone's `agbox.yaml`, `.git/config`, hooks) is read by
  nothing on the host; the outbound list and the approved settings live on
  the host; the agent's managed settings are
  generated there too and mounted read-only. The one folder of agbox's
  state the agent writes, its proposal, decides nothing: agbox reads it
  without following links, refuses all but `sandbox.install`, `sandbox.setup`,
  `sandbox.image`, `sandbox.services` and domains, and applies it only after
  the user agreed on the host. In one run alone, the setup the user left to the
  agent in `agbox init` (noted in agbox's state, and over once they answered or
  it ended without a proposal), it may also add hidden patterns, stand-ins for
  hidden files (a file git holds on the host that is not hidden), files to copy
  that are not hidden, variables, MCP servers, and which of the folder's remotes
  and which hosts need a token: never a token, an `auth` name (agbox names each
  after its host), `host_values`, `host_ports`, `mounts`, open outbound or less
  hidden. That run starts with no token but the agent's, no MCP server
  (the project's own, `.mcp.json` or `.codex/config.toml`, neither), no `host_values`, `host_ports` or
  mount, and strict outbound, after the user was told what the agent reads. The one request the agent can make of the
  agbox waiting for its session is `agbox-fetch`'s, through a socket of that
  session's own: a fetch as `agbox pull` makes it, with no arguments, and
  rate-limited. The agent's login is kept on the host only (no setting
  puts it in the sandbox): the agent's token, and the git tokens of `auth`,
  are readable by the proxy's user alone, never by the agent. The proxy adds
  the agent's token, in the header of the kind the stored token is (told by
  its prefix on the host; none known: no start), to the agent's API host and
  paths alone, and drops every other credential header the agent sends
  there. For an agent that takes no other address than its API's own (Codex),
  the proxy ends its HTTPS connections to that one host, adds the login to the
  exact calls listed for it and refuses every other call there; the agent gets
  a login file without secrets, mounted read-only. A login that must be renewed
  is renewed on the host alone, under a lock; the proxy gets its access token,
  and neither it nor the sandbox ever the refresh token. `agbox token setup` runs the agent's setup command in a throwaway
  container of agbox's own image (the default base and the agent's CLI,
  never a folder's image or install steps) with nothing of the host mounted. The
  Claude app's `--app-login` still puts the app's own login in the session, and
  signing in from Codex's app while connected could put that login there.
  The proxy adds a
  git token to the git requests of the repositories `git.access` gives it
  only. So are the tokens remote MCP servers' `auth:` gives hosts: the proxy
  adds each to calls to its host alone, for MCP's methods. So are those of
  `security.api_tokens`: the proxy opens the HTTPS connections to those exact
  hosts alone, and adds each token to its host's requests, for its methods and
  paths, never to git's, dropping every credential and cookie the agent sends
  with them and every cookie of the answer; the hosts are never the agent's
  API's nor a remote MCP server's (whose calls would pass by the log). The
  sandbox trusts for it an authority made at the start, limited to those
  hosts, whose key is deleted once it has signed the proxy's one certificate,
  before the agent runs. `api_tokens` need `outbound: strict`, or there is no
  start. So does `security.limits`: to a host it names only its methods,
  `OPTIONS` (at its `paths` alone, when it has any), its exceptions and the addresses of `security.inject`'s
  `fields` pass, over HTTPS and plain HTTP alike, with headers that name
  another method or address dropped; its other ports, and subdomains without
  a limit of their own, are refused (the git port's requests are
  `git.access`'s to give). So do the secrets of `security.inject`, on hosts under the same
  limits (none in `api_tokens` too): a field of a body or a parameter of the
  query is swapped only at exactly a rule's address, in the place it names and
  where the whole value is the placeholder (a password is made only in a field
  that says `{created}`, never for a name of `auth`, and its master goes to no
  site and into no variable); a header only at and below its
  address, with the agent's credentials and cookies dropped; no header that
  names another address or method goes with a secret; a mailbox's password goes
  only into the login of its own host, and only commands that read (`SEARCH`,
  `FETCH`, `EXAMINE` and the like), each taken apart and written anew, reach it,
  in the folders its limit lists. Every answer of those
  hosts has the secrets starred out where they stand as they are or as a page,
  a URL or JSON writes them (never a 2FA code, nor one of under 6
  characters, and of made passwords the last 200 used since the start). The sandbox's variables hold
  placeholders, under a prefix no variable of agbox's has. With
  `security.mcp_log` its port passes the listed servers' own URLs alone, so
  no call with a token goes past the log. With `outbound: strict` every
  connection the proxy makes for the agent, on any of its ports (but DNS
  lookups, of service names alone), is in the egress log, with its
  destination and byte counts and nothing of its contents. Both logs are
  in a folder only root may enter, written through a descriptor root opened. No SSH key or
  SSH agent of the user reaches the sandbox: git reaches every remote over
  HTTPS, an SSH one rewritten by rules in the system git config agbox
  writes, and `auth` takes tokens alone (`ssh:` is refused).
  A token goes only to the remotes `git.access` names, by name (no
  every-remote, pattern or URL key is accepted), and every remote that gets
  a token is pinned with its URL at approval: a new or changed one asks first, also at the
  first start; a proposal's remotes are pinned as shown, once agreed to;
  `agbox init` never pins, and approves only the exact
  text it wrote, and only while the file still holds it: agbox.yaml, and
  agbox.local.yaml only when what it kept there (MCP servers, variables,
  memory, mounts) was approved as it was, and never one it migrated from
  `compose:` (re-run to change some settings, only when every file was
  approved). Repository paths compare as git hosts compare them,
  case-insensitively and without trailing `.git`, in agbox and the proxy
  alike. The git port gives a token only to the repository of a remote
  `git.access` gives that token by name. Two remotes of one repository
  given different tokens stop the start.
- Files agbox writes into the folder from this machine (`agbox.yaml`,
  `agbox.local.yaml`, `.gitignore`, `AGBOX-RULES.md`, the agents'
  instruction files) are never written through a link: one there, dangling
  or not, is refused, and files are opened with O_NOFOLLOW (new ones with
  O_EXCL).
- The sandbox never reaches this machine or the local network but the TCP
  ports `security.host_ports` lists, on this machine's addresses alone (the
  firewall opens each before refusing the address; the proxy refuses this
  machine always); no setting opens more.
- Firewall rules and the proxy are in place before the agent runs, and the
  agent cannot change them: it runs unprivileged, with no capabilities and
  `no-new-privileges`; root, while setting up, has only the capabilities that
  takes.
- Settings run code on the host (`host_values`) only once the user approved
  them. `sandbox.setup` runs in the sandbox alone, as the agent's user, after
  the firewall and the proxy are in place, with nothing the agent doesn't
  have: never as root and never on the host, since the agent can change what
  its commands run. Its record in the clone decides only whether they run.
- Fail closed: when agbox cannot set up a protection, the sandbox does not
  start.

## 3. Keep settings, generation and execution separate

- `config.py` parses and validates `agbox.yaml` into a `Config`; nothing
  downstream reads the YAML again.
- `generate.py` derives files from a `Config` and makes no Docker calls.
- `docker.py` and `cli/` talk to Docker and the user. The wizard asks
  questions through a `UI` and writes nothing itself.
- Everything generated is rewritten on every run from the settings; never
  make a generated file the source of a fact.

## 4. Choose the smallest useful abstraction

- Start with clear functions and ordinary data structures. Use a class for
  cohesive state/behavior, a dataclass for a record, and a module for related
  operations.
- Add an interface at a real boundary: Docker, the terminal, another agent.
  Before adding a layer, name the concrete caller, variation, or invariant it
  isolates.
- Share code when it implements the same rule. Similar-looking code with
  different semantics need not share an abstraction.
- Split by responsibility and reasons to change, not by file size.

## 5. Make configuration truthful

- Every accepted key has a documented effect. Refuse unknown keys and
  malformed values with a message naming the file and the key; never silently
  ignore them.
- Normalize shorthand once, where the settings are parsed.
- Do not invent syntax when ordinary YAML fields, strings, and lists express
  the same thing clearly. The comments `agbox init` writes are the reference
  for each key; keep them in step with the code.

## 6. Give each fact one authority

- Decide which module owns each fact: a path, a name derived from the folder,
  a default. Others call it rather than recompute it.
- Anything a recipe depends on is part of the recipe hash, so a change to it
  rebuilds the image. Bump `IMAGE_FORMAT` when the image and the generated
  compose file must change together.
- Write files the sandbox reads while it runs (the outbound list) by
  replacing them atomically.

## 7. Keep what runs inside the sandbox minimal

- The proxy and the scripts run on whatever the base image has: standard
  library Python, POSIX `sh`, and the packages `setup.sh` installs. Support
  both apt- and apk-based images.
- Shell scripts live in `assets/` as real files, checked with `sh -n`; values
  reach them through placeholders filled by `generate.py` or the environment,
  never by splicing untrusted text into shell source.

## 8. Write ordinary, readable Python

- Follow `pyproject.toml`, the supported Python version, and local naming and
  import conventions. Use the project's formatter, linter and strict mypy.
- Prefer explicit control flow, comprehensible comprehensions, standard
  library tools, and context managers.
- Use `None` deliberately for absence. Keep `Any` near genuinely untyped
  input (parsed YAML) and narrow it before it goes further.
- Keep comments focused on constraints and reasons. Remove obsolete comments.
- Add a dependency only when its concrete benefit exceeds the maintenance
  cost; agbox has one, PyYAML. The SSH gateway's libraries (paramiko and its
  own) are not dependencies: `agbox enable ssh --gateway` fetches them, after
  asking, pinned in assets/ssh-requirements.txt, and only sshgateway.py
  imports them.

## 9. Handle failures and command data precisely

- Raise `AgboxError` (or `ConfigError`) for what the user can fix, with a
  message that says how; `cli/main.py` reports it. Let anything else surface
  as a bug.
- Pass commands as argument lists with `shell=False`. The only shell commands
  are the user's own (`install`, `setup`, `host_values`), run as written.
- Use assertions for internal invariants, not validation of user input.

## 10. Verify behavior in proportion to risk

- Unit tests (`tests/unit/`) cover a module through its public functions;
  integration tests (`tests/integration/`) run git, shell commands or the
  CLI. None of them needs Docker.
- A change to the sandbox boundary is also checked with a real container:
  `scripts/test-docker` runs `tests/docker/` (skipped elsewhere), which
  check mounts, the workspace helper, the session socket and services as
  Docker enforces them; add a case there for what the change allows or
  refuses, or build a container and try it from inside.
- For a bug fix, reproduce the failure and add a regression test when it
  protects meaningful behavior.
- Avoid tests that merely duplicate constants or implementation structure.
- Never write a key, token, password or other credential from memory, not
  even a public key or an "example": it may be someone's real one. Build test
  values in the test (`tests.helpers.public_key`, made-up bytes) or use a
  value that is plainly fake (`sk-ant-oat01-test`).

## 11. Finish the change coherently

- Update the README, `documentation/`, the comments in the `agbox.yaml`
  template, and `CHANGELOG.md` when behavior changes. Do not claim guarantees
  stronger than the implementation and tests support.
- Report what changed, why, what was verified, and any remaining limitation.

## Quick review before handing off

- Does every sandbox invariant above still hold?
- Is this the simplest design that satisfies the current requirement?
- Does each fact have one owner, and is every accepted setting validated and
  documented?
- Does a change the image depends on change its recipe hash?
- Do tests protect the changed behavior through the relevant public boundary?

Readability and project consistency are the baseline, not rigid ceremony. See
[PEP 8](https://peps.python.org/pep-0008/) and
[PEP 20](https://peps.python.org/pep-0020/).
