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

## Not yet

- Added projects work with `sandbox.workspace: shared`. An isolated
  workspace takes the main project alone for now.
- A folder mounted writable in two running sandboxes (shop's, with billing
  added, and billing's own) has two agents writing it at once; agbox doesn't
  warn about it.
