# Working with agbox

This project may run inside [agbox](https://github.com/from-developers-for-developers/agentic-sandboxes):
a Docker sandbox for coding agents that works in its own clone of this
repository and sees nothing else.
The same commands must work in the sandbox and on the host.

## Telling where you are

`AGBOX=1` is set inside the sandbox and nowhere else. Branch on it only where
the two really differ; one code path for both is better.

## What is different inside

- **Only a clone of this repository**, at the same absolute path as on the
  host. Sibling folders, your home folder and tools installed on the host
  are not there.
- **Some files are hidden**: they read as empty, or a stand-in is shown in
  their place. Secrets are the usual ones.
- **Linux**, as an unprivileged user with the host user's ids: no root, no
  sudo, no Docker. `docker` and `docker compose exec` don't work.
- **Network**: only the listed domains on the internet, through a proxy set in
  `HTTP_PROXY`/`HTTPS_PROXY`. The host and the local network are unreachable;
  the project's own compose services are reachable by service name. Only
  those names resolve: other names are "not found" inside, and the proxy
  resolves the sites it connects to.
- **A home of its own**: no host configuration, credentials or caches.

## Working in a clone

The sandbox holds the project as a clone of the repository of its own, in a
Docker volume, at the same path (`AGBOX_WORKSPACE` is always `isolated`):

- **Only commits leave.** Nothing else written in the clone reaches the host's
  folder by itself (but for the shared folder below, and changes to
  `sandbox.copy`'s files the user stores with `agbox pull`): not files, not git config or hooks. The user fetches the sandbox's
  branches as `agbox/<branch>` (`feature/foo-123` becomes
  `agbox/feature/foo-123`) or gets them through a push.
- **`$AGBOX_SHARED` is for files without git** (`.agbox/shared` here): what the
  user puts there comes in, and what you leave there for them reaches them
  within seconds or once they run `agbox pull`, as they set it up. git ignores
  it: never commit it. A project added to the sandbox has its own.
- **Commit on the branch you start on.** It is the one checked out where
  agbox was started (the folder's, or a worktree's). Uncommitted changes stay
  in the sandbox. The user's uncommitted work arrives in your working tree
  at a start while you haven't changed the branch; once you have, it stays
  out.
- **The host's commits are `host/<branch>`.** agbox brings them in at each
  start and, while a session runs, within seconds of their being made. At a
  start it fast-forwards your branch when you haven't committed on it;
  otherwise, and during a session, you rebase onto or merge `host/<branch>`. The host's other branches are local branches here too
  (`dev`, `main`), kept up to date until you commit on one.
- **Committed files are there**, plus the user's uncommitted work as above
  and what `sandbox.copy` lists. Ignored
  files (`.env`, `.venv`, `node_modules`, build output) are not: install
  dependencies inside (`sandbox.setup` in `agbox.yaml` does it at the start
  for everyone), and expect local configuration to be missing.
- **Folders of the sandbox's own** (`sandbox.folders` in `agbox.yaml`) hold
  other files here than on the host; those at `/mnt/NAME` are the host's,
  read-only.

## Writing utilities that work in both

- **Run tools directly when they are installed; go through a container only
  when they are not.** The sandbox usually has the project's tools installed,
  the host may run them in a container:

  ```sh
  if [ -n "${AGBOX:-}" ]; then
    exec tool "$@"
  else
    exec docker compose exec -T app tool "$@"
  fi
  ```

- **Take addresses from the environment, with defaults.** A service is
  `db:5432` from the sandbox and `127.0.0.1:5432` from the host; neither should
  be written into the code.
- **Use paths inside the project**, relative to its root. Never `~`, a sibling
  folder or an absolute host path.
- **Keep platform-specific output apart.** A virtual environment,
  `node_modules` or a build made on macOS does not run on Linux: give each
  platform its own location, or rebuild it.
- **Don't rely on secrets being readable.** When one is missing or empty, stop
  with a message that says which, rather than failing later.
- **Honour the proxy variables** in anything that reaches the network (never
  look a site's address up yourself first), and
  expect unlisted domains to be refused; `agbox blocked`, on the host, lists
  them.
- **Write only inside the project**, and never require root.
