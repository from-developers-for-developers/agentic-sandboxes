# Plan: isolated only, host-only login, fewer settings

Decided 2026-12-23. Branch `isolated-only`. agbox offers one way that favours
speed and security over flexibility. Each slice below lands as its own
commit(s) on the branch, with `scripts/test` passing, docs, the `agbox.yaml`
template comments and `CHANGELOG.md` updated in the same slice.
`documentation/python-agent-rules.md` section 2 is rewritten where an
invariant changes (shared-workspace ones go), never weakened silently.

## Why

Shared mode mounts the live folder and hides by path: a walk of the folder at
every start, every spelling of every hidden name on case-insensitive disks,
and a whole-folder search when something hidden moved. Isolated mode (a git
clone in a Docker volume) needs none of it, is faster on macOS (no file
sharing), and its security story is one sentence: nothing reaches your folder
but commits you fetch.

## Slices

### 1. Isolated is the only workspace

- `sandbox.workspace` goes: `shared` is refused with a message on how to move
  (commit, then start: the clone is made from the repository); `isolated` is
  refused as no longer needed (remove the line). The template and `agbox init`
  no longer write it.
- Every folder (main and added projects, global settings included) must be the
  top of a git repository with a commit (`workspace.check_repository`).
- Removed with shared mode: the bind mount of the folder, the spelling machinery
  (`spellings.py` and its checks, the wizard's `_spelling_problem`), the
  hidden-files check (`hiddenguard.py`), what-git-runs approval and the
  read-only hooks/config mounts (`gitguard.py`, `generate.sandbox_protected`),
  read-only settings-file mounts, shared-only docs (limitations, AGBOX.md,
  how-it-works, architecture).
- Hidden and replaced paths in the clone come from git, not a walk: the files
  of the commit the clone checks out (`git ls-tree -r`) matching `hidden`, plus
  `sandbox.copy` entries filtered by `hidden` inside the entries only.
  `hidden.resolve`'s folder walk is no longer used by a start.
- The Claude app (SSH) path starts the isolated sandbox like a terminal start
  (fill the clone first).

### 2. Uncommitted work goes into the clone

At each start (and `agbox sync`), what you have not committed reaches the
agent's branch working tree: staged and unstaged changes to tracked files
and new files you staged (`git diff HEAD --binary`), minus anything `hidden`
matches. Untracked files never cross (changed after review: a merged
`.gitignore` change could otherwise pull in an untracked secret).
Applied in the clone only when the agent has not changed its working tree
since the last start; otherwise left out and said so.

### 3. agbox init for repositories and folders of repositories

- No workspace question. In a folder that isn't a repository: offer
  `git init` and a first commit; or, when it holds repositories (one level
  down), set the folder up as a sandbox of those repositories: the folder
  itself holds `agbox.yaml` and is not cloned; each repository is a project
  (`sandbox.projects`), cloned at its own path.
- `check_repository` accepts a main folder that is not a repository only when
  it has projects; nothing of the folder itself is mounted then.

### 4. Host-only agent login

- The proxy's credential becomes general: per agent, the variable holding the
  placeholder, the header (`Authorization: Bearer`, `x-api-key`), host and
  paths. Claude gains Anthropic API keys (`ANTHROPIC_API_KEY`, `x-api-key`)
  beside the `setup-token` token.
- `agbox token set` can get the token without Claude installed: it runs
  `claude setup-token` in a throwaway container of the sandbox image (no
  folder mounted, outbound strict) and stores what it prints.
- `agent.login` goes: host is the only way. `sandbox` is refused with how to
  store a token; `host` is refused as no longer needed.
- Not in scope: the Claude app's `--app-login` (on hold with the app support).

### 5. Settings that can't weaken the sandbox

- `compose:` in `agbox.local.yaml` goes; replaced by named settings agbox
  turns into compose itself:
  - `agent.env`: variables for the agent; names starting with `AGBOX_`, the
    proxy's and the credentials' variables refused.
  - `sandbox.memory`: the sandbox's memory limit.
  - `sandbox.mounts`: absolute host paths mounted read-only at the same path;
    your home folder itself, `~/.ssh`, `~/.config`, the Docker socket and
    anything above home refused.
  A file with `compose:` is refused, naming what maps to the new settings.
- `sandbox.network` goes (`services` only).
- `security.host_access: true` becomes `security.host_ports: [5432, …]`: the
  sandbox reaches only those ports of your machine; the local network stays
  closed.
- `git.access` names a credential per remote only: no `"*"`, no URL patterns.
- Git over HTTPS with tokens only: SSH remotes are rewritten to HTTPS inside
  the sandbox (`url.<https>.insteadOf <ssh form>`); `auth` entries with
  `ssh:` are refused; the filtering SSH agent, the SSH-key steps of
  `agbox init` (new key in 1Password, key files, `agent.toml` checks) go.
  1Password `op://` tokens stay.
- Kept as they are: `host_values`, `outbound` (strict by default), every
  `image` form, global settings.

## Out of scope

The Claude app (`agbox enable ssh`) beyond keeping it working; other agents
(later, through the general credential of slice 4, API keys or long-lived
tokens only).
