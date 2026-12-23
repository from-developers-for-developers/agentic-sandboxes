# Several projects in one sandbox

Sometimes the work spans projects: a change in `shop` needs one in `billing`,
which shop calls over its API, and billing's tests should run too. One
sandbox can hold both. The main project's `agbox.yaml` lists the others;
each is a clone of its own repository at its own path, and gets every
protection the main project gets.

```yaml
# shop/agbox.yaml
sandbox:
  services: [db]                  # shop's own stack: `db`
  projects:
    - path: ../billing
      services: [api, db]         # billing's stack: `billing-api`, `billing-db`
```

`agbox add-project ../billing` writes the entry for you: it checks the folder,
lists billing's compose services to pick from, says what billing's own
settings add and what still needs you, and shows the change before writing.
`agbox projects` lists what is added; `agbox remove-project billing` takes one
out, even when its folder is gone or its settings no longer read. None of them approves anything: the next start shows the change and asks.

Putting projects in one sandbox is a choice to trust one agent with all of
them: what it reads in one (an issue, a dependency, a file) can steer what it
does in the others, and every domain and service the sandbox allows serves
them all. Add a project when the work needs it, not by default.

## A folder of repositories

When the projects sit together in one folder that is not a repository
itself, that folder can be the sandbox:

```yaml
# work/agbox.yaml  (work/ holds shop/ and billing/, each a repository)
sandbox:
  projects:
    - path: ./shop
    - path: ./billing
```

`agbox init` in such a folder proposes this: it lists the repositories right
inside it, for you to uncheck any (see
[configuration.md](configuration.md#setting-a-folder-up)). Then:

- nothing of the folder itself goes into the sandbox: it is not cloned and
  not mounted. Only its `AGBOX-RULES.md`, if it has one, is mounted
  read-only, as any folder's is. Its `CLAUDE.md` or `AGENTS.md` is not, so
  `agbox init` puts the rules into each repository, pointed to from that
  repository's own instruction files;
- the agent starts in the folder's path, where each project is its own
  clone, at `work/shop` and `work/billing`, exactly as an added project is
  (below); the folder's path itself is empty but for them and belongs to
  root, so the agent can't write there;
- its `security.hidden` applies in every project, matched both from the
  project's folder (`.env` hides `shop/.env`) and from the folder
  (`shop/config/key.json`). A repository it hides can't be a project;
- `sandbox.copy` and `security.replace` are refused there: there is no clone
  of the folder to copy into or show a stand-in in. Give them in each
  project's own `agbox.yaml`;
- `agbox fetch`, `agbox sync`, `agbox stop` and the fetch when a session ends
  work on the projects' clones; the folder has no branches of its own.

A start needs at least one project: a folder that is not a repository and
lists none stops with the `git init` hint, which mentions `sandbox.projects`
when it holds repositories. A folder that is a repository is cloned as
always, and its projects stay outside it, beside it; only a folder of
repositories holds its projects. Your global settings never make a folder of
repositories: `sandbox.projects` is for a folder's own `agbox.yaml`.

## What an added project gets

The same as the main project, worked out from its own folder:

- a clone of its own, so nothing the agent writes there reaches your folder
  but the commits you fetch (see below);
- the main project's `hidden` patterns, matched in its clone, so its
  committed `.env` and keys look empty;
- its `AGBOX-RULES.md` read-only;
- its remotes that `git.access` gives a credential, pinned with their URLs
  when you approve;
- the services of its compose stack you name, its stack's project name
  approved like the main one's;
- its folder counts as the agent's everywhere agbox refuses a link it could
  have changed or a key it could swap: a `replace` source, a Dockerfile or
  an SSH key or agent socket in any of the sandbox's folders is checked as
  one in the main folder is, and a Dockerfile's build context leaves out every folder's
  hidden files.

The main project's settings decide everything else, for the whole sandbox:
the image and `install`, the outbound list, `host_access`, the agent and its
MCP servers.

## Its own agbox.yaml

When the added project has an `agbox.yaml` of its own, what belongs to its
folder is merged in:

- `security.hidden` (after the main project's: only ever more is hidden) and
  `security.replace`;
- `sandbox.copy`, copied into its clone;
- `auth` and `git.access`, for its remotes: its entries are named
  `billing.ENTRY` here, its remotes `billing:REMOTE`, and its `"*"` reaches
  its own remotes alone. A token stays stored under its own name, so one you
  set up for billing serves both. Its repository patterns only add: one
  whose repositories a pattern of the main project's (or of a project added
  before it) already covers is not used, since the more specific pattern
  wins and would take those repositories from the main project's
  credential. `agbox add-project` says which.

Nothing else of it is used: its image, domains, MCP servers, its own
`projects:` (only the main project's list counts, so two projects that add
each other just work) and its `agent.env`, `sandbox.memory` and
`sandbox.mounts`. Its files are
approved with the main project's settings: a change to them asks again.

## Service names

The main project's services keep their names; an added project's are
`NAME-SERVICE` (`billing-db`) unless you give others:

```yaml
    - path: ../billing
      services: {api: api, db: money-db}
```

Two services of one name would each answer it, at random, so agbox refuses
a name that two services would have (names compare without case, as DNS
does). It cannot see a name another container on `sandbox.network` answers
to: keep those apart yourself. Two stacks with one compose project name
(folders of one name default to it) are refused too: give one a `name:` in
its compose file.

An added project's own code still looks for its services by the names its
config uses (`DB_HOST=db`), which in this sandbox are another project's, or
nothing. `agbox add-project` points out each such line of its `.env`. To
point it at the renamed service, keep a copy of `.env` without secrets
(`.env.agbox`, with `DB_HOST=billing-db`) and add, in billing's
`agbox.yaml`:

```yaml
security:
  replace:
    .env: .env.agbox
```

The sandbox then shows `.env.agbox`, read-only, where `.env` is; your own
`.env` is unchanged, and its secrets never enter. A host name written into
the code itself has to change there.

## Its clone

Each added project is cloned like the main folder (see
[isolated-workspace.md](isolated-workspace.md)): its repository goes into a
Docker volume of its own, mounted at its path, and nothing the agent writes
there reaches your folder but the commits you fetch. So each added folder
must be the top of a git repository with a commit; `agbox add-project`
checks, and so does every start.

- A start or `agbox sync` takes each project's branches in, following the
  branch checked out in its folder; its `sandbox.copy` comes from its own
  `agbox.yaml`.
- `agbox fetch`, and the fetch when a session ends or the agent commits,
  bring every clone's branches out. An added project's arrive in its own
  repository as `agbox-<main folder>-<hash>/<branch>`
  (`agbox-shop-3f9a1c/feature/x` in billing's; the hash is of the main
  folder's path, so two folders named `shop` that both add billing keep
  apart), never under the `agbox/<branch>` a sandbox of billing's own
  fetches there. One clone that fails to fetch doesn't stop the others.
- Its clone is the main sandbox's, not billing's own sandbox's: the two never
  share a checkout. The clone belongs to the folder, not to the name it goes
  by: renaming a project keeps its clone; pointing a name at another folder
  starts a new one.
- A project added while a session runs gets its clone at the next start.
- A project taken out keeps its clone, but nothing fetches from it any more:
  `agbox fetch` before `agbox remove-project`, or add it back (same folder)
  to reach it again. `agbox reset --all` removes every clone of the sandbox,
  one of a project taken out included.
- ww's side of the sandbox is the main project's alone.
