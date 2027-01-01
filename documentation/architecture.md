# Architecture

## Purpose

agbox turns one settings file, `agbox.yaml`, into a Docker Compose service
that runs a coding agent in a container which works in its own clone of one
folder's git repository and sees nothing else of the machine. Everything it generates is derived from the settings,
regenerated on every start, and never edited by hand; what the agent must not
change is kept outside its reach, or read-only inside it, and only commits
cross between the clone and your repository (and `sandbox.copy`'s files, out
only as you choose).

## System shape

```text
agbox.yaml (+ agbox.local.yaml)
        |
        v
 config.load -> Config --> approval.check (the user approved exactly these settings)
        |
        +--> generate.dockerfile -> image recipe (+ recipe hash) --> docker build
        |
        +--> generate.write_all  -> compose.<agent>.yaml, entrypoint, proxy,
        |                           setup
        |
        v
 docker compose run  -->  entrypoint (root): firewall, outbound proxy,
                                             its credential port (the
                                             agent's token), its git port
                                |
                                v
                          setpriv -> the agent, as an unprivileged user
```

## Modules

All under `src/agentic_sandboxes/`:

| Module | Owns |
| --- | --- |
| `config.py` | `agbox.yaml`: its template, parsing and validation (`Config`); `agbox.local.yaml`'s own settings (`agent.mcp`, `agent.env`, `auth`, `git`, merged over `agbox.yaml`'s) and this machine's (`sandbox.memory`, `sandbox.mounts`, each mount checked: `mount_refused`), `env_refused` for `agent.env`, and `migrate_local` for a file with the gone `compose:`; finding the settings for a folder (its own, a parent's, or the global ones), and the folders agbox keeps state in. |
| `errors.py` | `AgboxError`, the base of every error reported to the user, and `ConfigError`. |
| `hidden.py` | Matching `hidden` patterns (`.gitignore`-like) against a list of paths (`match`: the files of a commit, letter case told apart), or a folder of this machine (`resolve`: a Dockerfile's build context, ignoring case on a disk that does); installed code (node_modules, vendor, Python and conda environments) is not searched, but in the shared folder, where the agent could make a folder look like it. |
| `selfanalysis.py` | When the agent starts with the agbox-self-analysis skill (`assets/skills/`): on a folder's first start (to propose what is missing), after a proposal was applied (to verify it), and after its settings changed, naming the changes; what was analysed is kept in the folder's state. The agbox-setup skill, which only you start, proposes a fix for what fails; both share `assets/skills/proposal.md`. |
| `proposal.py` | What the agent proposes for its sandbox: the writable proposal folder in the folder's state, reading it without following links, the allowlist (`install`, `setup`, `image`, `services`, `domains`, each with a reason), editing `agbox.yaml`'s text with its comments kept (checked: the result means the old settings plus the proposal, nothing else), approving the new text when the old one was approved, and undoing it when the sandbox won't start. `review.py` has you go through it, `cli/proposals.py` around it; `cli/sandbox.py` has the agent go on with its last conversation to verify. |
| `agentsetup.py` | "Let the agent set it up" in `agbox init`: the note in the folder's state that the next run is that setup, what the settings must not give it, its empty list of MCP servers (so the project's own don't start), and why its skill (agbox-project-setup) runs. |
| `review.py` | Going through changes one at a time, each shown by itself and agreed to: the agent's proposals, and settings (`approval.py`) and build inputs (`buildguard.py`) that differ from the approved ones. The first no stops. |
| `setupproposal.py` | What a proposal may hold besides in that run (hidden patterns, stand-ins, files to copy, variables, MCP servers, which remotes and hosts need a token): checked against this machine, tokens named after their host, shown with the risky ones last, and `agbox.local.yaml` written with what is yours. `proposalentry.py` holds what both share. |
| `sandboxfolders.py` | `sandbox.folders` as written: its entries, and the checks the settings alone allow; `workspace.py` checks the folders themselves. |
| `workspace.py` | The sandbox's workspace, a clone of each folder's repository: the check that a folder is one (`check_repository`), the clone's volume, what it hides (`covered`: the files of the commit checked out, from `git ls-tree`, that `hidden` matches, and `replace`), what goes into it (a bundle of your branches and tags, your remotes, the branch checked out where agbox started, `sandbox.copy`), what comes out (`agbox pull`: a bundle fetched as `refs/remotes/agbox/*`, read without following links, size-capped, objects checked), and the folders of `sandbox.folders` (`make_folders`, `check_folders`). The git work in the volume is `assets/workspace.sh`, run by `cli/workspace.py` in a helper container with no network. |
| `generate.py` | Everything written for Docker: the Dockerfile with its recipe hash, the compose file, the mounts that hide and replace paths, the managed agent settings and MCP servers (mounted, not in the image), the git identity. |
| `agentversion.py` | The latest version of an agent's CLI, asked for at most once a day and kept in agbox's cache. |
| `hostwatch.py` | While a session runs, looks at your repositories every few seconds and has your new commits sent into the clones (`cli.workspace.send_for_session`: `sync-git`, without `sandbox.copy`). |
| `agentwork.py` | For `agbox git` (`cli/gitview.py`, the screen): the agent's branches and commits from `refs/remotes/agbox/*`, checking one out detached, and making or fast-forwarding your branch of its name; no hook runs. |
| `copied.py` | What the agent changed in `sandbox.copy`: compares the clone's files (a tar archive the helper writes, read and never extracted) with the hashes of what was last copied in, and stores the changes here once you agree (`agbox pull`). |
| `shared.py` | The shared folder (`.agbox/shared`, `files` in your personal sandbox): makes it and has git ignore it, works out which of your files the clone needs, file by file, and with `sandbox.shared: live` stores the agent's unasked (`take_in`). |
| `livefiles.py` | With `sandbox.shared: live`, looks at both sides of the shared folder every two seconds while a session runs and has them exchanged once at rest (`cli.workspace.exchange_for_session`). |
| `docker.py` | Talking to Docker: the base image (including `sandbox.image: service:…`), networks, the services network, running containers, exposure warnings, and Docker Desktop's (file sharing that holds your home folder, an old build). |
| `approval.py` | Approved copies of the settings, and the prompt when they changed; `shown` prints text the agent may have written with its control characters as visible codes. |
| `buildguard.py` | What the base image is built from (a Dockerfile's text; a compose service's `image`, `build` and Dockerfile; the compose project name), compared with the approved copy before a start, and the refused build options. |
| `outbound.py` | The outbound list on the host: defaults (and the upload hosts refused by default), per-folder and global changes, `domain:port` entries, and the effective list published for running sandboxes. |
| `sandbox_proxy.py` | The proxy inside the sandbox (standard library only); copied into the image as `/usr/local/bin/agbox-proxy`. Listed domains on ports 443, 80 and 22 (others only as `domain:port`); on 443 the TLS ClientHello's SNI must name the domain asked for. A second port (127.0.0.1:3129) takes the agent's plain-HTTP API calls (`GET`/`POST`, the agent's paths only) and sends them over HTTPS to its API host alone with the token in its kind's header (`AGBOX_CREDENTIAL_HEADER`: `Authorization: Bearer` or `x-api-key`), dropping any credential header the agent sent; without a known kind it doesn't start. For remotes `git.access` gives a token, a third port (127.0.0.1:3130) takes git's smart-HTTP requests for those repositories only (`/HOST/PATH.git/info/refs`, `git-upload-pack`, `git-receive-pack`; compared case-insensitively, without trailing `.git`) and sends them to the host with its token as Basic authorization; the entrypoint points those remotes' URLs there with `url.<port>.insteadOf` in the system git config, an SSH one's too, and every other SSH remote to its repository's HTTPS address (`access.py`). For the hosts of `security.api_tokens` (`AGBOX_TOOL_HOSTS`) it ends the tunnel's TLS itself (`OpenedTls`) and sends each request on with the host's token (`ToolHandler`); for those of `security.inject` (`AGBOX_INJECT_HOSTS`) likewise, with the secrets its rules place, the answers masked (`InjectHandler`), and for those of `security.limits` (in `AGBOX_INJECT_HOSTS` too), which only the methods given reach, over plain HTTP as well (`limit_over`). For an agent that calls its API at its real address alone (Codex, `AGBOX_CREDENTIAL_OPENED`) it does the same for that host in place of the second port, for the exact calls listed (`OpenedHandler`), and reads the login again when `agbox-proxy credential` replaces it; with `outbound: open` it then passes any host but this machine. |
| `projectsetup.py` | `sandbox.setup` on the host: the file that hands the commands over, and what of the image they depend on. |
| `sandbox_project_setup.py` | `sandbox.setup` in the sandbox (standard library only), copied into the image as `/usr/local/bin/agbox-project-setup`: whether the commands have to run (a record in the clone's `.git`, which decides nothing else), running them as the agent's user, telling the agent of a failure, then becoming the agent. |
| `sandbox_imap.py` | `security.inject`'s mailboxes (`imaps://`) in the proxy (standard library only), copied into the image beside it as `agbox_imap.py`: the login's placeholder, and the few IMAP commands that read. |
| `sandbox_inject.py` | `security.inject` and `security.limits` in the proxy (standard library only), copied into the image beside it as `agbox_inject.py`: swapping placeholders in forms, JSON and queries, 2FA codes, passwords made for new users (`Creator`; `agbox auth show` calls it on the host too), which paths a limit passes (`Address`), and starring secrets out of answers. |
| `sandbox_mcplog.py` | The proxy's log of MCP calls (`security.mcp_log`; standard library only), copied into the image beside it as `agbox_mcplog.py`: reading the calls' JSON once they are over, masking secrets (`Scrubber`), the entries and the log's limits. With it, the proxy's API port takes every logged server's calls as `/NAME/PATH`. |
| `mcplog.py` | That log on the host: which servers it covers, and why not the others; what the proxy is given for it; where it is kept, and for how long; reading it (`agbox mcp-log`, `cli/mcplog.py`). |
| `egress.py` | The egress log on the host: where it is kept, and each connection's totals from its lines (`agbox egress-log`, `cli/egresslog.py`). `sandbox_proxy.py`'s `Egress` writes it, on every port, with `outbound: strict`. |
| `sessionlogs.py` | How the proxy's logs are kept on the host, a file per start: making the folder, removing old ones, reading and clearing. |
| `auth.py` | `auth:` entries on the host: a `token:` entry's stored token, or the one its password manager gives (`providers/`). |
| `access.py` | `git.access`: which token each remote gets (by its name alone), and the sandbox's git setup from it: the proxy's token routes and git's `insteadOf` rewrites, every remote over HTTPS. |
| `gitrepos.py` | The folder's remotes as git reads them, each named by its repository over HTTPS (an SSH host resolved as your ssh does, `ssh -G`; an SSH URL with a port of its own has none, `Remote.https_unknown`), and the user name a token goes with. |
| `detect.py` | What `agbox init` proposes: agents, the compose stack, secret-looking files. |
| `wizard.py` | The questions `agbox init` asks, against a `UI` protocol; it changes nothing itself. Run again where there are settings, it starts from them (`current`) and asks only about what you pick; `texts` splits the answers into `agbox.yaml` and `agbox.local.yaml`. |
| `tui.py` | The terminal widgets the wizard uses. |
| `providers/` | What keeps your tokens on this machine, behind one contract (`base.py`): a `Store` keeps agbox's own by name (`keychain.py`, `privatefile.py`; the first available is used), a `PasswordManager` is yours, read by reference at each start (`onepassword.py`). `__init__.py` lists them and picks; see [Adding a token provider](#adding-a-token-provider). |
| `personal.py` | Your personal sandbox (`agbox my`, `cli/my.py`): its folder, `~/.agbox/my`, with settings, a repository, each agent's instruction file and `files/` as its shared folder. |
| `private.py` | Writing a file only you can read. |
| `credentials.py` | The agent's token (and the other tokens agbox stores), checked and kept in this machine's store (`providers.store`), never in the folder. Which kind it is (subscription token, API key) is the agent's `Credential` (`agents/`), told by how it starts. |
| `chatgptlogin.py` | Codex's ChatGPT login: reading it from what the sign-in left, renewing it on this machine under a lock, what of it the proxy gets, and the login file without secrets the agent gets. |
| `loginkeeper.py` | Renews that login while a session runs, or an SSH app is connected, and hands the sandbox's proxy the new access token. |
| `tomltext.py` | Settings written as TOML, for Codex. |
| `agents/` | One module per agent (`claude.py`, `codex.py`): how to install it, its command, its home folder, managed settings and MCP servers (Codex's are translated from `.mcp.json` entries), and how it calls a skill. |
| `assets/` | The shell scripts the image runs: `setup.sh` (build time), `entrypoint.sh` (every start) and `certificate.sh`, which makes the certificate for the hosts whose connections the proxy opens (`security.api_tokens`', `security.inject`'s and `security.limits`', and Codex's API). |
| `cli/` | The command line: `parser`, `main` (dispatch and error reporting), `initialization`, `sandbox` (build, start, shell; goes on with the agent's last conversation after an applied proposal), `proposals` (asks you about the agent's proposal), `domains`, `token` (the agent's token: stored after its kind is checked, or got from `claude setup-token` or `codex login` in a throwaway container of agbox's own sign-in image: the default base and the agent's CLI, `generate.setup_dockerfile`). |

## What a start does

`agbox` (`cli.sandbox.prepare`, then `docker compose run`):

1. Finds the settings for the folder and loads them; refuses settings it does
   not know.
2. Checks every folder it clones is the top of a git repository with a
   commit (`workspace.check_repositories`). Checks the settings are
   approved: the same as the copy kept in `~/.config/agbox/approved/`, or
   confirmed by the user now. Then checks what the base image is built from against the approved copy
   (`buildguard.check`); a Dockerfile is built from that copy, with the
   hidden paths left out of its context, and a compose service from its
   approved `image` and `build` alone.
3. Works out the image recipe (base image and its ID, `install`, `host_values`
   read on the host, agbox's own scripts, the agent's version from
   `agentversion.py`) and its hash; rebuilds the image when
   the hash, or `IMAGE_FORMAT`, differs from the image's labels, and says why.
4. Publishes the effective outbound list.
5. Connects the listed services to the sandbox's private network.
6. Writes the compose file again, so the hidden paths of the commit checked
   out now are covered (`workspace.sandbox_covered`), and the agent's
   managed settings and MCP servers, which the sandbox mounts read-only (a
   change needs no rebuild), and warns about reachable containers that mount a hidden path
   or the folder itself,
   and about a Docker Desktop that shares your home folder with its VM or is
   more than 6 months old.
   It loads the agent's stored token (none, or one of no known kind: the
   start is refused before any build) and writes it to the state folder for
   the mount; the compose file gives the agent its kind's placeholder.
7. Makes or brings up to date the agent's clone of each folder in its
   volume (`cli.workspace.fill`): a helper container with no network takes
   your branches in and follows your branch. The compose file mounts each
   volume at its folder's path; nothing of the folders is mounted but
   `AGBOX-RULES.md`, read-only over the clone's.
8. Runs the container. Its entrypoint starts as root, sets the firewall rules
   (host, the gateway of every network joined, as agbox read them on the host
   (`AGBOX_GATEWAYS`), and the local network blocked; with `security.outbound: strict`,
   only the proxy's user may leave), closes
   the token's mount folder to all but root and copies the token where only
   the proxy's user can read it, makes the certificate for
   `security.api_tokens`', `security.inject`'s and `security.limits`' hosts and Codex's API and has the sandbox trust it, starts the proxy
   as its own user, writes the
   remotes' HTTPS rewrites into the system git config, and then runs the agent as `agent` with
   no capabilities and `no-new-privileges`. Root has only the capabilities
   this takes (`generate.capabilities`); started as anyone else, the
   entrypoint refuses to go on. The entrypoint's shell stays the
   container's main process with the agent as its child: it ignores SIGIO
   (signal 29, which Compose can forward from macOS's SIGINFO), passes on
   `docker stop` (TERM) and a closed terminal (HUP), and exits with the
   agent's status. With `sandbox.setup`, that child first runs the project's
   commands when they have to (`agbox-project-setup`), then becomes the agent.
9. When the session ends (also after `agbox bash`, and `agbox stop` of the
   SSH apps' sandbox), fetches its branches as `agbox/<branch>`
   (`cli.workspace.after_session`; a failure only warns), and
   removes the token's copy from the state folder once no sandbox of the
   folder runs.
10. Offers the proposal the agent left, if any (`cli.proposals.offer`; also
   before a start, for one left without a terminal): refused or shown and
   asked about, applied on a yes, and cleared either way. After one is
   applied to the agent's own start, it starts again from step 1 to verify,
   up to `ROUNDS` times; when that start fails, `agbox.yaml` is put back
   (`proposal.undo`).

## Generated files

In `~/.cache/agbox/folders/<hash>/` (one per folder, the hash of its path),
outside the folder so the agent can neither change them nor replace them with
links. Written atomically, never through a link; the compose file is rewritten
on every start:

| File | What it is |
| --- | --- |
| `compose.<agent>.yaml` | The service: mounts, environment (with this terminal's `TERM`, `TERM_PROGRAM`, … when set), networks, user, capabilities, process and memory limits and the read-only `sandbox.mounts` (`agent.env` goes into the agent's managed settings instead, never the container's environment). Nothing is merged over it. |
| `<agent>.Dockerfile` | The image recipe, ending in its `agbox.recipe` label. |
| `setup.sh`, `entrypoint.sh`, `certificate.sh`, `proxy.py`, `inject.py`, `mcplog.py`, `fetch.py`, `project_setup.py` | Copied into the image. |
| `project-setup.json` | With `sandbox.setup`: its commands and what they need, mounted read-only. |
| `empty` | The empty file mounted over hidden files. |
| `skills/` | agbox's skills, mounted read-only for the entrypoint to copy where the agent reads them. |
| `proposal/` | The one folder the agent can write (at `/run/agbox/proposal`): the agent's proposal, read without following links and emptied after you answer. Not written by agbox, so not atomic; `.dockerignore` keeps it out of the build context. |
| `agent-setup` | There while the next run is the setup you left to the agent (empty; not mounted). |

## State on the host

| Where | What | Who may change it |
| --- | --- | --- |
| `~/.config/agbox/agbox.yaml` | Global settings | You (`agbox init --global`) |
| `~/.config/agbox/approved/<hash>/` | The settings you approved, per settings folder, and what the base image is built from (`build.json`) | `agbox approve`, or a confirmed prompt |
| `~/.config/agbox/domains/` | Outbound changes, global and per folder | `agbox allow` / `agbox deny` |
| `~/.config/agbox/outbound/<hash>/domains` | The effective list, mounted read-only into the sandbox | agbox, at every change and start |
| Docker volume `agbox-<folder>-<hash>_<agent>-home` (global: `agbox-global-<agent>-home`) | The agent's settings and history | The agent |
| `~/.cache/agbox/mcp-log/<hash>/` | With `security.mcp_log`, a log per start of the agent's MCP calls | The sandbox's proxy, through a file root opens; the agent can't enter the folder |
| `~/.cache/agbox/egress-log/<hash>/` | With `outbound: strict`, a log per start of the connections the proxy made | As the MCP log |
| Docker volume `agbox-<folder>-<hash>_workspace` (an added project's: `…_workspace-<its folder>-<hash>`) | The agent's clone | The agent; your commits come in through the helper |

`XDG_CONFIG_HOME` and `XDG_CACHE_HOME` move these, as usual.

## Adding a token provider

A password manager (LastPass, Bitwarden…) or another place for agbox's own
tokens is one module in `providers/` and one line:

1. Write a class that fulfils `PasswordManager` or `Store` (`base.py`; what
   each method promises is said there). Give a password manager a reference
   form of its own (1Password's is `op://vault/item/field`): it is how agbox
   tells whose a `token:` is.
2. Add it to `MANAGERS` or `STORES` in `providers/__init__.py`. The first
   available store is this machine's, so one goes before `PrivateFile`,
   which always is.

The settings (`token:`, `user:`), each start, `agbox init`'s menus, and
`agbox auth` with the manager's own account, if it has one (`Account`), take
it from there. `tests/unit/test_providers.py` holds every provider listed to
the contract; its own commands and errors get tests beside it, as
`test_onepassword.py`. Then name it in the texts, which are written by hand:
`git-and-credentials.md`, `configuration.md`, the comments of the
`agbox.yaml` template (`config.py`) and, when it has an account, `agbox auth`'s
help (`cli/parser.py`).

A token must never be in an error or in a command's arguments, and a
provider that can't say whether it has one raises an `AgboxError`, never
answers "none": callers would fall back to something wider. (The Keychain's
`security` takes a new token as an argument only, for the moment it runs.)

## Design decisions

- **A clone, not the folder.** The agent works in a clone of the folder's
  repository in a Docker volume; only commits cross, as git bundles, and
  the `sandbox.copy` files you choose to store, so nothing else it writes
  becomes something your machine runs.
- **Same path inside as outside.** The clone is mounted at the folder's host
  path, so absolute paths and sibling folders resolve the same.
- **Hiding by mounting over.** A hidden file is an empty read-only file
  mounted over the clone's; a hidden folder an in-memory one. Which ones is
  found with git from the commit checked out, at each start: no walk of
  your folder.
- **Nothing the agent can widen lives within its reach.** Your folder, its
  settings files and git directories are not mounted; the
  outbound list, the approved settings and the generated files live on the
  host, outside the folder; the agent's managed settings are generated there
  and mounted read-only; the firewall is set before privileges are dropped.
  The one folder of state the agent writes, its proposal, decides nothing
  until you agree to it on the host.
- **Nothing in the folder steers the host.** A `replace` source in the
  folder is refused when it is a symbolic link; compose runs with the
  approved settings copies and without the folder's `.env`; `host_values`
  commands run outside the folder; the base image is built only from approved
  inputs, and `services:` reaches the approved compose project.
- **Settings run code on the host** (`host_values`), so they run only once
  approved.
- **One image per settings folder and agent.** Global settings share one image
  and one agent home across every folder that uses them.
- **Standard library inside the sandbox.** The proxy and agbox-fetch
  run on whatever Python the base image has, with no packages.
