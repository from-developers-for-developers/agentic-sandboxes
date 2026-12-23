# Git and credentials

The folder's remotes work in the sandbox as they do on your machine, for any
host: an SSH remote written with an alias of your `~/.ssh/config` (such as
`git@work-git:team/app.git`) reaches the host, user and port the alias
names, and each SSH host's key comes from your own `known_hosts` (a host you
never connected to gets a warning at start: connect once, `git fetch`, on
your machine).

## Credentials

To fetch and push, a remote needs a credential. `auth:` names each one;
`git.access` says which remote uses which. Both are your own: `agbox init`
writes them to `agbox.local.yaml`, kept out of git, where they win over
`agbox.yaml`'s (a shared `agbox.yaml` can name `origin: deploy`, and each of
you say which key `deploy` is). `git.access` names remotes alone, by name
(an added project's as `PROJECT:REMOTE`): a remote it doesn't name gets no
credential.

```yaml
auth:
  deploy:
    ssh: ~/.ssh/app_deploy.pub   # or an `ssh-ed25519 AAAA…` line
  work:
    token: stored                # kept on this machine, never in agbox.yaml

git:
  access:
    origin: deploy               # a remote, by its name
    upstream: work
```

Every remote (`"*"`), repository patterns (`git.example.com/team/*`) and
URLs as keys are gone: each is refused with how to name the remote instead,
so that a credential goes only to remotes you named, each pinned with its
URL. To move: write one line per remote that needs the credential
(`git remote -v` lists them).

- **`ssh:`** a key from your SSH agent, named by its public key. agbox finds
  the agent that holds it at each start (your usual agent, 1Password,
  Bitwarden, Secretive: whichever holds it), so there is no socket to
  configure. When no agent holds it and its private key sits next to the
  `.pub` file, agbox offers to add it to your agent. Inside the sandbox, the
  agent's socket is reachable only through a small filter that signs with
  the keys in use and refuses anything else (other keys, adding or removing
  keys, locking); your agent's own approval prompt still decides each use.
  Each remote gets a host of its own in the sandbox's ssh configuration,
  with its key alone, so two repositories on one host can use two deploy
  keys. A private key file works too, but is copied into the sandbox, where
  the agent can read it; agbox warns at each start.
- **`token: stored`** a token kept in the macOS Keychain (elsewhere
  `~/.config/agbox`), asked for at the first start in a terminal, or set with
  `agbox auth set NAME` (a user name, `x-token-auth` if you leave it empty,
  then the token). In the sandbox, git sends the remote to agbox's proxy,
  which adds the token to its git requests only (fetch and push) and passes
  them on over HTTPS; the agent never sees the token, and the proxy adds it
  for the repositories `git.access` gives it alone, never for the host's API
  (a remote MCP server's token takes `auth:` on its entry: see
  [configuration.md](configuration.md#a-remote-servers-token-kept-on-your-machine)).
  The remote keeps its URL, SSH or HTTPS. A token goes to the repositories
  of the remotes you name alone. A token is kept per folder (`auth:` in
  your global settings: one for all folders). A host off the outbound list (a
  server of your own) needs `agbox allow HOST`; agbox says so at start.
- **`token: "op://vault/item/field"`** a token read from 1Password at each
  start instead (a secret reference, as `op read` takes it), so it is kept in
  1Password alone and changed there. The field holds `user:token`, or the
  token alone with `user:` beside it (a name or email, or another reference
  such as `op://vault/item/username`); without either, the user name is
  `x-token-auth`. It needs the 1Password CLI (`brew install 1password-cli`)
  with Settings › Developer › Integrate with 1Password CLI turned on in the
  app: a start then asks 1Password, which asks you to approve (Touch ID) once
  per terminal session, for as long as 1Password keeps it unlocked. What is
  read goes the same way as a stored token, to the proxy alone. A sandbox
  for SSH apps reads it when it starts, never at each connection: a value
  changed in 1Password is used from its next start.

  ```yaml
  auth:
    atlassian:
      token: "op://Private/Atlassian API token/credential"
      user: "op://Private/Atlassian API token/username"
  ```

  Approving `op` in the 1Password app lets it read your whole account, not
  only these items, until 1Password locks or the approval expires (10
  minutes unused). To expose less, read them with a **1Password service
  account** instead, which reads only the vaults it is given:

  1. In 1Password, make a vault for agbox's tokens alone (`agbox`, say)
     and move the items there; a service account can never be given your
     Private, Personal or Employee vault.
  2. Make a service account that may read only that vault (1Password ›
     Developer › Service accounts, or `op service-account create agbox
     --vault agbox:read_items`).
  3. Store its token with `agbox auth 1password set` (it asks, or reads one
     line from stdin): in the macOS Keychain, elsewhere in a file only you
     can read, one for every folder.
  4. Point the references at the new vault: `op://agbox/…`.

  agbox then gives the account's token to each `op` it runs, in that
  process's environment alone (not to the sandbox, not to your shell), with
  the 1Password app turned off for it: it never asks you to approve, and an
  item outside the account's vaults stops the start instead.

  Either way, a start reads all the references it takes with one
  `op inject`, so `op` signs in to 1Password (or asks the app) once, not
  once per reference. When that fails, it reads each alone with `op read`,
  to say which one 1Password refused and why; with the app, that asks to
  approve again.
  `agbox auth 1password` says which way tokens are read;
  `agbox auth 1password clear` goes back to the app.

Best is a credential for these repositories only: a deploy key, a repository
or project access token, or a fine-grained token. `agbox auth` lists the
entries and whether each is ready; `agbox auth clear NAME` removes a stored
token (a 1Password one is only listed, never read for it).

## Setting it up with agbox init

`agbox init` does this in one step, "Git remotes": it proposes a token kept on
this machine for each HTTPS remote, and for each SSH remote a new key for
that remote alone, made in 1Password (with its `op` command) or in
`~/.ssh`; its public key is shown, to add on the host as a deploy key. Never
one of your own keys by default: it may open every repository of yours. Take
them with one key, change one remote, or give none. A changed remote can get
a key your agents hold (your usual one, and 1Password, Bitwarden or
Secretive, found by their sockets) or a key file in `~/.ssh` (added to your
agent). The tokens are asked for once `agbox.yaml` is written.

### A new SSH key in 1Password

1Password's SSH agent serves only the vaults its `agent.toml` lists
(`$XDG_CONFIG_HOME/1Password/ssh/agent.toml` when that variable is set, else
`~/.config/1Password/ssh/agent.toml`); with no such file, only each
account's built-in vault (Private, Personal or Employee). agbox recognises
that vault by the type `op` reports for it, so a renamed one counts, and a
shared vault named "Private" doesn't; it goes by the name only when `op`
reports no type. A key in any other vault looks fine in
`agbox init`, but the next start stops with "no SSH agent here holds the key
of …". So, before making the key, `agbox init` lists your vaults (`op vault
list`) and asks which one gets it, marking those the agent serves whole and
proposing the first of them. An `agent.toml` entry naming one item, or an
account alone, doesn't mark a vault. If `agent.toml` can't be read (it isn't
valid TOML, or agbox runs on Python 3.10, which has no TOML reader), nothing
is marked. Nothing is marked either when `$XDG_CONFIG_HOME` is set and its
`agent.toml` differs from `~/.config`'s (or only `~/.config` has one): the
1Password app may not see a variable your shell sets (a macOS app doesn't,
unless it is set for it), so which file it reads isn't known. If 1Password
doesn't list the vaults, the key goes to your default vault, as before.

Once the key is made, agbox asks 1Password's agent for its keys for up to
ten seconds. If the new key isn't among them, it prints what to add to
`agent.toml`:

```toml
[[ssh-keys]]
vault = "agbox"
```

Once `agent.toml` lists any `[[ssh-keys]]`, 1Password serves only what it
lists, so list your Private/Personal vault too if you want its keys served.
agbox reads `agent.toml` but never writes it.

With a 1Password service account stored (`agbox auth 1password set`), agbox
also lists that account's vaults. A vault it can read is marked, and choosing
one gets a warning, since that account could read the new private key.

## Several remotes

Each remote gets what `git.access` names for it. A repository with a GitHub
remote on an SSH key and a second remote on a token works:

```yaml
auth:
  github:
    ssh: ~/.ssh/app_deploy.pub
  mirror:
    token: stored
git:
  access:
    origin: github
    mirror: mirror
```

The proxy adds a token only to the repository of a remote `git.access`
gives it (compared as git hosts compare paths, case-insensitively and
without a trailing `.git`). Two remotes of one repository can't have
different tokens: the start stops and says so.

## Remotes are pinned

Every remote that gets a credential, with its URL, is part of what you
approve: an agent that pointed a remote elsewhere or added one (it can't write the
folder's git config, but could set up a repository of its own) gets the
next start to show the change ("remote origin: OLD → NEW, gets work") and
ask you first. A credential from your global settings going to a host for
the first time from this folder is said so. agbox follows a `.git` file only
into the worktree or submodule it really is, never into another repository
of yours.

[limitations.md](limitations.md) lists what a credential in the sandbox can
still be used for while it runs.
