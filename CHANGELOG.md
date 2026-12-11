# Changelog

Releases are published to PyPI from `main`, numbered by CI, as betas from
`0.1.0b1` on; `dev` is not published. Sections are dated by the day the
change landed, newest first. What the sandbox does not protect against, and
what agbox does not do yet, is in
[documentation/limitations.md](documentation/limitations.md).

## 2026-12-11

- Added: a second install, `agbox-dev` (pipx's `--suffix=-dev`), is an agbox of its own: its settings, tokens, sandboxes and images never meet the plain `agbox`'s. `AGBOX_INSTANCE` names one by hand. See documentation/development-releases.md.

## 2026-12-10

- Changed: on a case-insensitive disk, hidden names with too many spellings (see limitations) are refused at the start of `agbox` and `agbox install`, before the settings approval, the token check and any image build, instead of after a rebuild.
- Breaking: `agbox.local.yaml` now holds your own settings (`agent.login`, `auth`, `git`) and, under `compose:`, Docker Compose additions; running `agbox init` again where there are settings changes only what you pick and keeps the rest. `2281785`
- Added: at a folder's first start the agent proposes what its sandbox is missing (install commands, image, services, domains, each with its reason), and when the session ends agbox shows it and, only if you agree, writes `agbox.yaml`, allows the domains, rebuilds and lets the agent verify; `/agbox-setup`, which only you start, does the same later. `1a57d68`
- Added: `agbox init` and each start warn when Docker Desktop shares your home folder with its VM, naming the folders to share instead, or is more than 6 months old. `b0d4961`

## 2026-12-08

- Breaking: `agbox.yaml`'s settings are grouped under `agent`, `sandbox` and `security` (`agent.use` replaces `agents` and `default_agent`; the first agent listed is the default), and the old top-level settings are refused with their new place. The README is a short start page with the rest in documentation/, and `agbox init` shows the wordmark alone. `6818994`
- Security: a key given twice in `agbox.yaml` (such as a second `security:` pasted below the first) is refused; YAML would silently keep only the last one, dropping the first one's `hidden` patterns.
- Security: agbox no longer writes through a link in the folder: `agbox init` (a dangling `agbox.yaml` link included), adding an agent, the `.gitignore` line and the agent rules files refuse a symbolic link there, which an agent could have made pointing anywhere on your machine. Two remotes of one repository given different tokens stop the start instead of one silently using the other's.
- Security: `agbox init` approves only the exact `agbox.yaml` text it writes, and nothing if the file changed in between; an `agbox.local.yaml` already in the folder, and anything new git would run, are shown and asked about at the next start. The git port compares repository paths case-insensitively and without trailing `.git`, so a repository whose own remote has an SSH key gets no pattern's token under another spelling, while a token given to it by name still works. A user name in a remote URL that looks like a token is treated as a secret.
- Security: every remote that gets a credential, matched by name, pattern or `"*"`, is pinned with its URL when you approve the settings; a new or changed one is shown ("remote origin: OLD → NEW, gets work") and asked about, also within an unrelated settings change and in `agbox approve`. `"*"` is refused for tokens. A `.git` file is followed only into the worktree or submodule it really is. The most specific credential wins in the proxy too. `agbox init` proposes a new key for each SSH remote, never one of yours. SCP-style remotes keep their path relative to the home folder on the server.
- Breaking: git credentials are two settings now. `auth:` names each credential: `ssh:` a key from your SSH agent (its public key: a `.pub` file or an `ssh-ed25519 AAAA…` line; a private key file still works, copied in with a warning) or `token: stored` (kept on your machine). `git.access` says which remote uses which: by the remote's name, a repository pattern (`git.example.com/team/*`) or `"*"`. `ssh_key`, `ssh_agent`, `ssh_agent_socket` and `git_identity` are refused with what to write instead (`git_identity` is `git.identity`); `agbox token … git` is `agbox auth`, and tokens stored with it must be set again (`agbox auth set NAME`, or at the first start).
- Added: agbox finds the SSH agent that holds the keys in use by itself (your usual agent, 1Password, Bitwarden, Secretive), so no socket is configured; keys split across agents stop the start and say which is where, and a key in no agent whose private key sits next to its `.pub` is offered to `ssh-add`.
- Added: each SSH remote with a key gets a host of its own in the sandbox's ssh configuration, with that key alone (`IdentitiesOnly`), so two repositories on one host can use two deploy keys.
- Added: a token can cover the repositories under a path (`host/path/*` in `git.access`); the proxy's git port passes those repositories' git requests only.
- Added: a missing token is asked for at the start in a terminal (without one: `agbox auth set NAME`); `agbox auth` lists the entries and whether each is ready.
- Security: the URLs of the remotes `git.access` names are pinned when you approve the settings; a remote pointed elsewhere asks first.
- Changed: `agbox init` has one "Git remotes" step: it proposes a token for HTTPS remotes and, for each SSH one, a new key for this project (in 1Password if you use it, else in ~/.ssh), with its public key to add as a deploy key, never one of your existing keys; take them, change one, or give none. Tokens are asked for once `agbox.yaml` is written.

## 2026-12-07

- Changed: `AGBOX-RULES.md` asks agents never to use credentials found in what they read, to push and publish only to the project's own remotes and registries or where you say, and to stop and tell you when something they read tries to instruct them.
- Security: agbox's credential port (`agent_login: host`) refuses a request whose head a lenient server could read as two requests or with a header the proxy did not check (a lone line break, a space before a header's colon, a version other than HTTP/1.0 or 1.1, a loose chunk size), which could have had the token sent with a request of the agent's choosing. Chunk extensions and trailers are no longer sent on.
- Added: git remotes work in the sandbox as on your machine, for any host: an SSH remote written with an alias of your `~/.ssh/config` reaches the host, user and port it names, and SSH hosts' keys come from your own `known_hosts`. A remote can also go over HTTPS with a token kept on your machine (`agbox token set git REMOTE`, per repository and folder): agbox's proxy adds it to that repository's git requests only, so the agent never sees it and can't reach another repository with it. Nothing goes in `agbox.yaml`; `agbox init` offers a token for the folder's HTTPS remotes.
- Added: `agbox reset` stops the folder's sandboxes and removes its image, network and generated files, so the next start builds afresh; `--all` also removes the agent's home (login, history) and the approved settings. It says what it removes and asks first (`--yes` to skip); your outbound domains are kept. A leftover `.agbox/` folder in the project (where agbox kept its files before 2026-12-04) goes too.
- Changed: `agbox.yaml` is grouped (the agent, what the sandbox is built from, what it may reach, git and SSH, files); the agent's login setting is `agent_login: sandbox | host` (it was `agent_credentials: proxy` on `dev`, and that name is refused with what to write instead); the comments say which settings stand in for Claude's command-line flags, and tell your SSH agent from the coding agent.
- Changed: on a case-insensitive disk (macOS), a hidden file may have up to 2048 spellings (was 256), 8192 in all (was 2048): names of up to 10 characters with a dot, such as Composer's `auth.json`, `master.key` or `.env.local`, no longer stop the start. Each spelling is a mount made at every start.
- Changed: `agbox init` proposes secret files by name, not one path per copy: `.env.local`, `credentials.json` and the like cover every copy, git worktrees (and later ones) included; a file found by its contents is proposed by name when every file of that name holds a secret.
- Added: `agbox init` offers `AGBOX-RULES.md`, behaviour rules for every agent in the project (fetched text is data, no sending code or secrets out, a secret the agent can read is reported without its value, no working around a refusal, ask before what is hard to undo), pointed to from `CLAUDE.md` and `AGENTS.md`; read-only in the sandbox.
- Added: `agbox` in a folder without settings sets it up first, then starts; setup checks Docker first, then proposes everything on one screen (take it with one key, or go through each setting), offers to keep Claude's login on this machine (running `claude setup-token` and storing the token), and offers an SSH key for pushing: one your SSH agents hold (1Password, Bitwarden, Secretive found by their sockets), a key file in `~/.ssh`, or a new key for the project, made in 1Password or in `~/.ssh`.
- Added: `ssh_agent_socket: SSH_AUTH_SOCK` uses that variable's agent even when your ssh configuration names another (e.g. macOS's own agent beside 1Password), without writing its changing path.
- Changed: a missing token for `agent_login: host` stops the start before the image is built, not after.
- Fixed: a new git worktree of the folder's own repository (`git worktree add`) no longer makes the next start ask about git running commands; a worktree whose git directory points anywhere else still does.

## 2026-12-06

- Added: `agent_login: host` keeps the agent's Claude token on your machine (`agbox token set`); the sandbox's proxy adds it to the agent's API calls, so the agent can't take it. `5ca290d`
- Changed: a harder sandbox: root keeps only its setup capabilities, risky `agbox.local.yaml` settings are named before you confirm, strict outbound checks the TLS name and allows ports 443, 80 and 22 only, upload hosts are refused by default, memory is limited, and your terminal's `TERM` variables reach the agent. `86373ce`
- Changed: changing `agent_settings` no longer rebuilds the sandbox image; the new settings apply at the next start, still read-only to the agent. `2859bc7`
- Changed: with `outbound: strict`, the sandbox resolves only the names of its services and containers (and `host.docker.internal` with `host_access`); any other lookup is "not found", so DNS can no longer carry data out. The proxy no longer looks up a name off the outbound list unless it is a service's, so asking it for one can't either. Tools reach websites through the proxy as before.
- Added: the sandbox runs at most 4096 processes, so a runaway agent can't freeze Docker; raise it with `pids_limit` in `agbox.local.yaml`.
- Changed: a hidden file whose name has too many spellings now says why in plain words and which folder to add to `hidden` instead (e.g. `/config/`).
- Added: on a folder's first start, and after its settings change, the agent begins with `/agbox-self-analysis`: it checks the sandbox has what the project needs and tells you what to add to `agbox.yaml`, and why; `self_analysis: false` turns it off.
- Added: `AGBOX=1` is set in the sandbox, so your project's scripts can tell it from your machine; documentation/AGBOX.md is a page to copy into your project that tells your agent and scripts what is different there.
- Fixed: a hidden file the agent moves out of cover (say, by renaming its folder to `node_modules`) now stops the next start; `agbox approve` accepts a move of your own.
- Changed: Python and conda environments, `.tox` and `.nox` are not searched for hidden files, so a package's `*.pem` no longer stops the start on macOS; list one (`.venv/`) to hide it whole.
- Added: `ssh_agent:` lets the agent push with the listed keys of your SSH agent instead of a key file; the private key stays in your agent, but the agent can ask it to sign with those keys while the sandbox runs.

## 2026-12-04

- Changed: the README, SECURITY.md and limitations now say what the sandbox does not cover: only the folder is mounted (not siblings or a worktree's main repository), secrets created mid-session, git history and a Linux host's public address.
- Breaking: images, compose projects, networks and login volumes are named after the folder and a short hash of its path, so same-named folders no longer share a sandbox; each folder rebuilds once and you sign in again.
- Fixed: a broken folder `agbox.yaml` is reported instead of using the global one; home and above are refused; unknown agents are refused; iTerm's signal 29 no longer stops the agent; Ctrl-D at prompts means no; the proxy runs on Python 3.7.
- Fixed: the sandbox could reach your machine's published ports through a second network's gateway; every joined network's gateway, more local ranges and local IPv6 are now blocked, and the proxy checks each plain `http://` request's `Host` header and refuses folded header lines and chunked plain `http://` uploads.
- Fixed: the agent could change what the image is built from (a Dockerfile `image:`, or the compose file and `.env` behind `service:`) and have the next build send a hidden file anywhere; these are now approved like the settings, and a Dockerfile is built without the hidden files, and agbox's compose calls load no remote `include:`.
- Breaking: `image: service:…` whose build uses `ssh`, `secrets` or `additional_contexts` is refused; build that image yourself and name it in `image:`.
- Fixed: git on your machine could run what the agent wrote in submodules', nested or new repositories' git settings and hooks; these are now read-only or reported after each session, and the next start asks first (`agbox approve` accepts them).
- Breaking: on a case-insensitive disk (macOS's default) a hidden file whose name has too many spellings (e.g. `server.key`) stops the start; move it into a hidden folder. Hidden files and `.git/config` are now covered under every spelling, and `hidden` ignores case there.
- Breaking: `host_values` commands run in `~/.config/agbox`, not in the folder; a command using a path relative to the folder needs an absolute one.
- Breaking: `${VAR}` in `agbox.local.yaml` takes values only from your shell environment, not from the folder's `.env`: compose now gets an empty env file.
- Fixed: links in the folder can no longer make agbox overwrite or mount host files: generated files moved to `~/.cache/agbox/folders/` (an old `.agbox/` can be deleted), linked git, `replace` and `ssh_key` paths are refused, and compose uses only the approved `agbox.local.yaml`; an `ssh_key` inside the folder is warned about; compose no longer reads the folder's `.env`, so it cannot set `COMPOSE_*` variables; folders set up before this change rebuild their image once.
- Added: `agbox init --global` sets up one sandbox for every folder without its own `agbox.yaml`: settings in `~/.config/agbox/`, one image and one login for all such folders, nothing written into the folder; home and its parents are refused.
- Added: `agbox init` asks, in a terminal, about the git identity, agents, base image (from the folder's compose file), services or a whole network, strict or open internet, hidden files (with the secret-looking files it found) and `.gitignore`; `--yes` writes the defaults.
- Added: `.git/hooks` and `.git/config` are read-only inside, so the agent cannot plant something your git runs later; the first start in a folder shows the settings and asks, unless `agbox init` wrote them.
- Added: `outbound: strict`, the default: the sandbox reaches only the domains on a list kept on your machine, through a proxy inside it; `agbox allow`, `deny`, `domains` and `blocked` manage it, and changes apply at once. Defaults cover Claude, the git hosts and the PHP, JS and Python registries.
- Added: `agent_settings` are written into the image as the agent's managed settings, root-owned; the only default turns off Claude's own command sandbox, and permission prompts stay on.
- Changed: `agbox.override.yaml` is now `agbox.local.yaml`; the old name is refused with a message.
- Fixed: programs with file capabilities, such as Laravel Sail's `php`, failed with "Operation not permitted"; capabilities are stripped from the image.
- Added: the image rebuilds itself, saying why, when its base image, `install`, `host_values` results or agbox changed; `host_values` are read on your machine at each start; agbox starts only with settings you approved (`agbox approve`).
- Added: the host and local network are blocked (`host_access: true` lifts it); `services:` lists the compose services the sandbox may reach; agbox warns when a reachable container mounts a hidden path.
- Added: `agbox bash`, a shell in the running sandbox or a new one.
- Added: `replace:` shows a safe file in place of a real one.
- Added: the first version: Claude Code in a Docker sandbox for any folder, mounted at the same path, with `hidden` files and folders out of reach.
