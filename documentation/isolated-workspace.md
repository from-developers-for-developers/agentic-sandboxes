# The workspace: a clone of your repository

Your folder is not mounted into the sandbox at all. The agent works in a
clone of the repository of its own, and **only commits leave it**, when you
fetch them (and files of `sandbox.copy` you choose to store, [below](#files-git-doesnt-hold)). Nothing it writes can become something your machine later runs:
not git's hooks or config, not a `Makefile`, a hook manager's files or a
tool's state. If you already work through commits, branches and pull
requests, this costs you nothing.

So the folder must be the top of a git repository with at least one commit
(`git init` and commit first if it isn't), and so must every added project's
and a folder started with your global settings. What you haven't committed
comes in too, on the agent's branch, while the agent hasn't changed it (see
below); files git ignores come only through `sandbox.copy`.

```yaml
sandbox:
  copy: [config/local.yml]   # files git doesn't hold that the agent needs
```

Until 2026-12-23 the folder itself could be mounted instead
(`sandbox.workspace: shared`); that is gone, and agbox refuses the setting
with how to move. `sandbox.workspace: isolated` only says the line is no
longer needed: remove it.

## How it works

- **The clone** lives in a Docker volume (`agbox-<folder>_workspace`),
  mounted at the folder's own path, so paths look the same as on your
  machine. It persists between sessions: uncommitted work, installed
  dependencies and caches stay. Only `agbox reset --all` removes it.
- **At every start** agbox bundles your branches and tags with git on your
  machine and takes them into the clone as `host/<branch>`: the first time
  all of them, after that only the commits the clone doesn't have yet (none:
  no bundle), and everything again when the clone has lost what those build
  on. The branch
  checked out where you started agbox (the folder's, or a worktree's) is the
  agent's branch:
  - new to the clone: made from yours and checked out;
  - the agent hasn't committed on it: fast-forwarded to yours;
  - both of you committed: left as it is, and the agent is told to rebase
    onto or merge `host/<branch>`;
  - the agent has uncommitted work on another branch: it stays there, and
    agbox says so.

  Your other branches are made in the clone too, so the agent can start
  from them (a workflow that branches from `dev`), and fast-forwarded to
  yours while the agent hasn't committed on them and no worktree of the
  clone has them checked out. One the agent committed on is its own, and
  left alone.
- **Your uncommitted work** reaches the agent's branch at every start and
  `agbox push`, as git on your machine finds it where you started agbox:
  staged and unstaged changes to the files git's index holds, new files
  you staged included (`git diff HEAD --binary`), as one patch the helper
  applies with `git apply`. Nothing is searched but by git, and nothing of
  it is committed in the clone.
  - Untracked files never come in, whether git ignores them or not: stage a
    new file (`git add FILE`) to bring it in, or name it in `sandbox.copy`.
    So a `.gitignore` that stops ignoring a file (a merge, say) brings
    nothing new into the sandbox.
  - Left out: every path `security.hidden` matches (letter case ignored) or
    `security.replace` covers, staged or not; the whole patch above 256 MiB
    (agbox says so: commit instead).
  - Applied only while the agent has changed nothing: the agent's branch is
    checked out in the clone, still at your commit (the agent hasn't
    committed on it), and its working tree holds only what agbox brought in
    at the last start. That is taken out again first, so your newer commits
    fast-forward the branch and your work of now replaces it.
  - Otherwise it stays out and agbox says why, in one line: "your
    uncommitted changes were not brought in: the agent has its own changes
    on dev" (or its own commits, or another branch checked out). During a
    session (`agbox push` while it runs) it waits for the next start.
  - `agbox pull` doesn't count your uncommitted work, as brought in, among
    the agent's uncommitted changes.
- **The clone's remotes** get your remotes' URLs, so pushing works as configured
  in `git.access`; a remote whose URL holds a password or token is left out.
- **`sandbox.copy`** names files and folders git doesn't hold that the agent
  needs (a local configuration, test data). They are copied in at every
  start and `agbox push`, but for an entry the agent changed something in
  since (see [below](#files-git-doesnt-hold)). Links are not copied, and
  an entry `security.hidden` matches is refused: show a stand-in with
  `security.replace` instead. Inside an entry, what `hidden` matches is
  left out; only the entries are searched, never the whole folder. An entry
  that isn't on your machine is named at the start. [With ww](#with-ww),
  files of yours in `.ww` can be entries (`.ww/documents`), ww's own state not.
- **Hidden files** are found with git, not by searching your folder: the
  files of the commit checked out where you started agbox that
  `security.hidden` matches read as empty in the clone, matched folders
  look empty, and `security.replace` shows its stand-in. Letter case is
  ignored: `.env` hides `.ENV` too. Your uncommitted work leaves out what
  they match before it goes in.
- **`AGBOX-RULES.md`** is your machine's, mounted read-only over the
  clone's: the agent can't rewrite the rules its next session reads. A change to them reaches the sandbox once it is in your
  folder (committed or not), never from the agent's own edits.
- **The git work in the volume** runs in a short-lived helper container of
  the sandbox's image, with no network, every capability dropped but what
  handing a new volume to the agent's user takes, no new privileges, and no
  hook or fsmonitor of the clone run. Your machine only ever runs git on its
  own repository.

## Getting the agent's work

```sh
agbox pull            # the sandbox's branches, as agbox/<branch> here, and its files (below)
git log agbox/feature/foo-123
git diff dev...agbox/feature/foo-123
git switch -c feature/foo-123 agbox/feature/foo-123   # take it as yours
```

`agbox pull` has the helper bundle the clone's branches and fetches the
bundle into your repository with `+refs/heads/*:refs/remotes/agbox/*`:

- only the branches that differ from yours come out: one the agent made or
  committed on; your own branches, as the clone took them in, don't come
  back as `agbox/<branch>`;
- only `refs/remotes/agbox/*` is written: never your branches, `origin/*` or
  tags; a branch the agent named `dev` arrives as `agbox/dev`;
- every object is checked as it arrives (`transfer.fsckObjects`);
- a bundle carries no config, hooks or files, and nothing is checked out:
  the agent's files reach your working tree only when you switch to or merge
  one of its branches, which is when you review them, as any pull request;
- the bundle is read without following a link, and refused above 4 GiB;
- `--prune` also drops `agbox/<branch>` for branches the sandbox deleted,
  or that are yours again (the agent's commits merged in, nothing of its own
  left on them).

agbox also fetches when a session ends, so `agbox/<branch>` is up to date
once you are back at your prompt; if that fails, it warns, and `agbox pull`
tries again (the commits stay in the clone meanwhile). It never prunes on its
own. `agbox pull` works whether or not a session runs. Uncommitted changes
in the sandbox are not fetched; `agbox pull` says how many there are. The
agent can also push its branches itself, where `git.access` lets it.

### Looking through it: `agbox git`

`agbox git` opens a screen of what the agent committed in this folder's
sandbox, added projects included. It first shows what is here already, and
fetches the rest meanwhile, as `agbox pull` does (branches only).

- **Branches** (the list it opens with), the latest first: name, date of the
  last commit, its hash and message, and how it compares with your branch of
  that name: `new` (you have none), `+3 new`, `yours has it`, or
  `+3, both changed`.
- **New commits**: those none of your branches has: date, hash, branch and
  message.

| Key | What it does |
| --- | --- |
| ↑ ↓, page up/down, home, end | move |
| tab, ← → | the other list |
| c | check out the agent's branch here, at the commit shown, on no branch (`git switch --detach`); `git switch -` goes back |
| t | take it locally: make your branch of the same name, or move yours forward to it |
| r | fetch again |
| q, escape | quit |

Neither key loses anything of yours. Checking out stops when it would write
over uncommitted changes or a file git ignores (a `.env` of yours the agent
committed one of). Taking only fast-forwards: when you and the agent
both committed on the branch, it says so and leaves yours as it is. A branch
checked out in one of your worktrees is moved there, with its files. An added
project's branches are checked out and taken in its own repository. The
repository's git hooks don't run for either: with a hook manager, checking the
agent's branch out would run the agent's. Its files are in your folder from
then on: review them before you run anything. Without a terminal, `agbox git`
prints both lists.

### Fetched as the agent commits

While a session runs in your terminal, the sandbox can ask agbox for a fetch
now: `agbox-fetch` inside runs the same fetch as `agbox pull` here and
answers what came out (`ok`, then git's lines), or why it didn't. The
clone has a `post-commit` hook that runs it in the background after each
commit, so `agbox/<branch>` follows the agent's commits without waiting for
the session's end.

- It asks for that one thing: the request has no arguments, and what a fetch
  does is decided here, with the limits above.
- The request goes through a Unix socket of the session's own, in agbox's
  state for the folder and mounted into that session's container alone: no
  network port, and a request can only be about the sandbox it comes from.
  Inside, it is mounted where only root may go (Docker Desktop hands it over
  as root's): a relay that runs as root, with no capability but reaching it,
  offers the agent `/run/agbox/requests.sock` and passes each connection on
  as the one fixed request, reading nothing from it.
- Requests while a fetch runs make one more after it, and a fetch starts at
  least 15 seconds after the last one ended, so a burst of commits makes a
  fetch or two.
- Nothing is shown in your terminal, which the agent's session holds.
- The hook is added at each start and `agbox push` when
  the clone has no `post-commit` hook and no `core.hooksPath` of its own (a
  project's hook manager): the agent's own hooks are never replaced. Delete
  its `agbox-fetch` line to stop it; a removed hook is added back.
- Only a session in a terminal takes requests: a sandbox for SSH apps has no
  agbox waiting for it, and `agbox-fetch` there says so.

### Files git doesn't hold

What the agent changes in `sandbox.copy`'s files and folders, and in the
[shared folder](#the-shared-folder), is in no commit.
`agbox pull` lists it, for you to choose what is
stored here: each new or changed file is checked, space unchecks one, `d`
shows its differences, enter stores the checked ones and ctrl-c none.
An unchecked file stays in the sandbox, and the next `agbox pull` asks again.
`--yes` stores every new and changed file without asking.

- agbox remembers what it last copied in (a hash per file, with its data on
  your machine); what differs from that is the agent's.
- A file you changed too is never replaced: the agent's is saved next to it
  as `NAME.agbox`.
- What the agent deleted is in the list unchecked: checking it deletes your
  file. Never with `--yes`.
- Never stored: what `security.hidden` or `security.replace` covers, anything
  in a `.git` folder, links, agbox's own settings and rules file, and files git
  holds (commits bring those). New files are never executable.
- Until you pull, a start and `agbox push` leave an entry of `sandbox.copy` the agent changed
  as it is, and say so: your newer version of it waits too. `agbox push
  --force` replaces it with yours. Files the agent only deleted go in again.
- When a session ends, agbox says how many files the agent changed; it stores
  none by itself (but for `sandbox.shared: live`), and nothing in the sandbox can ask for it. In your personal
  sandbox ([`agbox my`](configuration.md#a-sandbox-for-no-project-agbox-my))
  it shows the list right then.

Read what you store as you would a stranger's file: a script, a document that
runs macros or an agent's instruction file acts on your machine once
something there opens it.

### The shared folder

`.agbox/shared` is there in every project, on both sides, each its own copy:
drop files in it for the agent, and tell it to leave there what it makes for
you (its path is `$AGBOX_SHARED` in the sandbox). Unlike `sandbox.copy`'s
entries, its files cross one by one:

- yours go in when new or changed, unless the agent changed the same file:
  then neither is touched, `agbox pull` stores the agent's next to yours as
  `NAME.agbox`, and `agbox push --force` replaces it;
- a file you delete is deleted in the sandbox too, unless the agent changed
  it. One the agent deletes stays here, and goes in again at the next start
  or `agbox push`, unless you check its deletion in `agbox pull`;
- links, hidden files, files git holds and `.DS_Store` never cross; empty
  folders neither. `hidden` applies everywhere in the folder, in installed
  code (`node_modules`) too. A new file arrives without execute permission.

With [`sandbox.shared: live`](configuration.md#files-both-ways-sandboxshared)
this happens by itself while a session runs in your terminal, and once more
when it ends: agbox looks every two seconds, and exchanges once nothing has
changed between two looks. The agent's files are stored without asking, but
for names starting with a dot and deletions, which wait for `agbox pull`. A
file you both changed is kept, the agent's next to it. A program of yours the
agent changed can't be run any more until you allow it (`chmod +x`). It stops,
and says so when the session ends, over 1 GiB in the sandbox's folder or 2 GiB
in yours; `agbox pull` then asks about what is there.
A sandbox of SSH apps has no agbox waiting: use `push` and `pull`.

## Giving the agent your newer work

```sh
agbox push             # your commits and sandbox.copy, now
agbox push --force     # replacing what the agent changed in sandbox.copy too
```

While a session runs in your terminal, your new commits go in by themselves:
agbox looks every few seconds whether a branch or tag of your repository moved
(a commit, a merge, a pull; pushing makes no difference), and sends it in. If
that fails, it says so when the session ends. `agbox push` does it at once,
with `sandbox.copy`, and is the way for a sandbox of SSH apps, which has no
agbox waiting for it. A secret you commit is readable to the agent as soon as
it is in.

During a session the agent's checkout is never touched: your new commits
wait at `host/<branch>` for it, and a branch it doesn't have checked out is
fast-forwarded when it can be. Your uncommitted changes wait for the next
start, when they come in as above.

## With ww

When the project runs ww (it commits `ww.yaml` or `ww.json`), the sandbox is
a ww side of its own (`WW_SIDE=agbox:<folder>`):

- its ww state is the clone's `.ww`, kept on your machine in
  `~/.local/share/agbox/workspaces/<id>/ww`, which ww here reads as a peer
  and never runs anything from. It covers the clone's own `.ww`, so a file
  there reaches the agent only as an entry of `sandbox.copy`, even when git
  holds it;
- `ww peer send TASK agbox:<folder>` hands it a task: the card lands in a
  folder mounted read-only at `$AGBOX_WW_CARDS`, where the agent starts it
  with `ww start --card`;
- `ww adopt` takes a sandbox task over here, at a commit of its branch you
  reviewed; ww's `branch_sources: ["agbox", "origin"]` (ww/git, in
  `ww.json`) lets ww find the branch as `agbox/<branch>`.

The first start prints the `ww peer add` command to run once. If the folder
was mounted into a sandbox before (agbox before 2026-12-23), run
`ww peer isolate` once: it marks the runs that were open then as untrusted.

## Added projects

With `sandbox.projects`, each added project gets a clone of its own the same
way, and its branches come out in its repository as
`agbox-<this folder>-<hash>/<branch>`; see [projects.md](projects.md). A
folder of repositories (not one itself) has no clone of its own: only its
projects are cloned, each at its own path inside it
([projects.md](projects.md#a-folder-of-repositories)).

## What it doesn't change

- **History is the same.** The clone holds your branches' whole history; a
  secret committed once is readable there, whatever `hidden` says.
- **Commits you merge are code you run.** Review the agent's branches as you
  would anyone's before running them.

See [limitations.md](limitations.md) for what the workspace does not do yet.
