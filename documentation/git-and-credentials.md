# Git and credentials

The sandbox reaches every remote of the folder over HTTPS, an SSH one too:
`git@github.com:team/app.git` and `ssh://git@github.com/team/app.git` are
`https://github.com/team/app.git` there. The remotes keep their URLs; git in
the sandbox rewrites them (`url.<https>.insteadOf <ssh>`, in a git config
agbox writes and the agent can't change). An SSH remote written with an
alias of your `~/.ssh/config` (such as `git@work-git:team/app.git`) is the
repository on the host the alias names (`ssh -G` says which); a host name
with an SSH-only label (`ssh.github.com`, `altssh.gitlab.com`, port 443
included) is the host without it. Neither SSH keys nor your SSH agent ever
reach the sandbox.

An SSH remote whose URL names another port
(`ssh://git@git.example.com:7999/proj/app.git`, as Bitbucket Server's are)
can't be mapped: its HTTPS address drops the port and may have another path
(`/scm/proj/app.git`). It is left as it is, so it can't connect from the
sandbox, and `git.access` giving it a token stops the start (`agbox init`
says so in its git step). Use the remote's HTTPS address instead, as your
git host shows it for cloning: `git remote set-url NAME https://…`.

## Tokens

To fetch and push, a remote needs a token. `auth:` names each one;
`git.access` says which remote uses which. Both are your own: `agbox init`
writes them to `agbox.local.yaml`, kept out of git, where they win over
`agbox.yaml`'s (a shared `agbox.yaml` can name `origin: deploy`, and each of
you say which token `deploy` is). `git.access` names remotes alone, by name
(an added project's as `PROJECT:REMOTE`): a remote it doesn't name gets no
token.

```yaml
auth:
  work:
    token: stored                # kept on this machine, never in agbox.yaml

git:
  access:
    origin: work                 # a remote, by its name
```

Every remote (`"*"`), repository patterns (`git.example.com/team/*`) and
URLs as keys are gone: each is refused with how to name the remote instead,
so that a token goes only to remotes you named, each pinned with its URL.
To move: write one line per remote that needs the token (`git remote -v`
lists them).

In the sandbox, git sends a remote with a token to agbox's proxy, which adds
the token to its git requests only (fetch and push) and passes them on over
HTTPS; the agent never sees the token, and the proxy adds it for the
repositories `git.access` gives it alone, never for the host's API (a remote
MCP server's token takes `auth:` on its entry: see
[configuration.md](configuration.md#a-remote-servers-token-kept-on-your-machine);
for `gh` and other tools that call the API, the same token can be listed in
[`security.api_tokens`](configuration.md#tokens-for-command-line-tools)).
A remote without a token goes to its repository's HTTPS address as it is,
which is enough to fetch a public repository. A host off the outbound list
(a server of your own) needs `agbox allow HOST`; agbox says so at start.

Best is a token for these repositories only, allowed to read and write
their contents: a repository or project access token (GitHub's fine-grained
tokens, GitLab's project access tokens, Bitbucket's repository access
tokens), or a fine-grained token. It goes with a user name: `x-token-auth`
unless you give the one your host asks for. GitHub, GitLab and Bitbucket take
any with such a token, so agbox asks for none there; to give one all the
same, paste `user:token`.

- **`token: stored`** a token kept in the macOS Keychain (elsewhere
  `~/.config/agbox`), asked for at the first start in a terminal, or set with
  `agbox auth set NAME` (the token, after a user name where the host needs
  one). A token is kept per folder (`auth:` in your global settings: one for
  all folders). When the Keychain is locked or refuses access, agbox says so,
  rather than going on as if no token were stored.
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
  item outside the account's vaults stops the start instead. So does a
  Keychain that is locked or won't give the account's token: agbox doesn't
  read through the app in its place.

  Either way, a start reads all the references it takes with one
  `op inject`, so `op` signs in to 1Password (or asks the app) once, not
  once per reference. When that fails, it reads each alone with `op read`,
  to say which one 1Password refused and why; with the app, that asks to
  approve again.
  `agbox auth 1password` says which way tokens are read;
  `agbox auth 1password clear` goes back to the app.

`agbox auth` lists the entries and whether each is ready; `agbox auth clear
NAME` removes a stored token (a 1Password one is only listed, never read for
it).

### From an SSH key

An `auth` entry with `ssh:` (a key from your SSH agent, or a key file) is
refused, naming the file and the entry: make a token for the repository as
above, write `token: stored` in its place, and store it with `agbox auth
set NAME`. The remote's URL stays as it is. The deploy key you added on the
host for agbox can go.

## Setting it up with agbox init

`agbox init` does this in one step, "Git remotes": it proposes a token for
each remote, SSH ones too, named after its host (`github`). Take them, change
one (a token or nothing), or give none. Tokens kept on this machine are asked
for once `agbox.yaml` is written.

Where you use 1Password (its app is installed, or `op` has an account), it
asks where each token is:

- **an item you have**: name the vault, then pick the item and the field that
  holds the token;
- **a new item**: paste the token and name the vault; agbox makes an API
  Credential item there with the token in its `credential` field. It is made
  at once, and stays if you stop init after;
- **this machine**: as without 1Password.

`agbox.local.yaml` gets the field's secret reference, never the token. The
vault is proposed again next time (`~/.config/agbox/1password/vault`). With
the app but not its CLI, init says how to install it, or takes a secret
reference you type.

## Several remotes

Each remote gets what `git.access` names for it:

```yaml
auth:
  github:
    token: stored
  mirror:
    token: "op://agbox/Mirror token/credential"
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

Every remote that gets a token, with its URL, is part of what you approve:
an agent that pointed a remote elsewhere or added one (it can't write the
folder's git config, but could set up a repository of its own) gets the
next start to show the change ("remote origin: OLD → NEW, gets work") and
ask you first. A token from your global settings going to a host for the
first time from this folder is said so. agbox follows a `.git` file only
into the worktree or submodule it really is, never into another repository
of yours.

[limitations.md](limitations.md) lists what a token in the sandbox can
still be used for while it runs.
