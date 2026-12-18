# Several projects in one sandbox

Sometimes the work spans projects: a change in `shop` needs one in `billing`,
which shop calls over its API, and billing's tests should run too. One
sandbox can hold both. The main project's `agbox.yaml` lists the others;
each is mounted at its own path, and gets every protection the main project
gets.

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

## What an added project gets

The same as the main project, worked out from its own folder:

- its git directories' hooks and config read-only, and what git there would
  run approved with the rest (a new hook asks before the next start);
- the main project's `hidden` patterns, resolved in its folder, so its
  `.env` and keys look empty;
- its settings files and `AGBOX-RULES.md` read-only;
- its remotes that `git.access` gives a credential, pinned with their URLs
  when you approve;
- the services of its compose stack you name, its stack's project name
  approved like the main one's;
- hidden files there that the agent moves are noticed at the next start, as
  in the main folder;
- its folder counts as the agent's everywhere agbox refuses a link it could
  have changed or a key it could swap: a `replace` source, a Dockerfile or
  an SSH key or agent socket in any mounted folder is checked as one in the
  main folder is, and a Dockerfile's build context leaves out every folder's
  hidden files.

The main project's settings decide everything else, for the whole sandbox:
the image and `install`, the outbound list, `host_access`, the agent and its
MCP servers.

## Its own agbox.yaml

When the added project has an `agbox.yaml` of its own, what belongs to its
folder is merged in:

- `security.hidden` (after the main project's: only ever more is hidden) and
  `security.replace`;
- `sandbox.copy` (for when added projects work in an isolated workspace);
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
each other just work) and its `agbox.local.yaml`'s `compose:`. Its files are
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

## In an isolated workspace

With `sandbox.workspace: isolated`, each added project is cloned like the
main folder (see [isolated-workspace.md](isolated-workspace.md)): its
repository goes into a Docker volume of its own, mounted at its path, and
nothing the agent writes there reaches your folder but the commits you
fetch. So each added folder must be the top of a git repository with a
commit; `agbox add-project` checks.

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
- ww's side of an isolated workspace is the main project's alone.

## Not yet

- A folder mounted writable in two running sandboxes (shop's, with billing
  added, and billing's own) has two agents writing it at once; agbox doesn't
  warn about it.
