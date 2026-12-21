#!/bin/sh
# agbox's workspace helper (see workspace.py): the git work in the volume that
# holds an isolated workspace's clone. agbox runs it in a container of the
# sandbox's image with no network, the volume mounted at the folder's path
# ($AGBOX_WORKSPACE), what goes in read-only at /run/agbox-workspace/in and a
# folder for what comes out at /run/agbox-workspace/out.
#
#   start        take your commits in, follow your branch, copy sandbox.copy
#   sync-git     take your commits in, leaving the agent's checkout alone
#   sync-files   copy sandbox.copy again
#   export       bundle the agent's branches for `agbox fetch`
#
# Started as root only to hand a new volume to the agent's user; everything
# else runs as that user. Lines for you go to out/report, one per line.
set -eu

# The tests point these elsewhere; in the helper they are as above.
in="${AGBOX_WORKSPACE_IN:-/run/agbox-workspace/in}"
out="${AGBOX_WORKSPACE_OUT:-/run/agbox-workspace/out}"
dir="$AGBOX_WORKSPACE"
action="${1:-}"

if [ "$(id -u)" = 0 ]; then
  chown "$AGBOX_UID:$AGBOX_GID" "$dir"
  # What Docker made as root's in the volume where the sandbox mounts over a
  # path the clone lacks (in/mountpoints, from the host), and the folders on
  # the way: the agent's user's, so git can write there later. Only at a
  # start, when no session runs; never through a link.
  if [ "$action" = start ] && [ -s "$in/mountpoints" ]; then
    while read -r rel; do
      [ -n "$rel" ] || continue
      path="$dir/$rel"
      while [ "$path" != "$dir" ] && [ "$path" != / ] && [ "$path" != . ]; do
        if [ ! -L "$path" ] && [ -e "$path" ] && [ "$(stat -c %u "$path")" = 0 ]; then
          chown -h "$AGBOX_UID:$AGBOX_GID" "$path"
        fi
        path=$(dirname "$path")
      done
    done <"$in/mountpoints"
  fi
  exec setpriv --reuid="$AGBOX_UID" --regid="$AGBOX_GID" --clear-groups \
    sh "$0" "$@"
fi

cd "$dir"
# The clone is the agent's: never run a hook or fsmonitor it may have set.
g() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false "$@"; }
report() { printf '%s\n' "$*" >>"$out/report"; }
has() { g rev-parse --quiet --verify "$1" >/dev/null 2>&1; }
# Checked out in a worktree of the clone other than this one: never moved.
elsewhere() {
  g worktree list --porcelain | sed -n 's#^branch refs/heads/##p' | sed 1d |
    grep -qxF -- "$1"
}
clean() { [ -z "$(g status --porcelain --untracked-files=no 2>/dev/null)" ]; }

# Your branches as host/<branch> and your tags, from in/refs: all of them,
# "<object> <ref>" a line. in/host.bundle, when there is one, holds only the
# commits the clone didn't have yet; a clone that lost some of what it builds
# on exits 75 (workspace.NEEDS_EVERYTHING), and agbox sends everything.
take_refs() {
  incoming=refs/agbox-incoming
  if [ -s "$in/host.bundle" ]; then
    if ! g bundle verify --quiet "$in/host.bundle" >/dev/null 2>&1; then
      echo "workspace.sh: the clone lacks what the bundle builds on" >&2
      exit 75
    fi
    g fetch --quiet --no-tags --no-write-fetch-head "$in/host.bundle" \
      "+refs/heads/*:$incoming/heads/*" "+refs/tags/*:$incoming/tags/*"
  fi
  updates=""
  while read -r object ref; do
    case "$ref" in
      refs/heads/*) target="refs/remotes/host/${ref#refs/heads/}" ;;
      refs/tags/*) target="$ref" ;;
      *) continue ;;
    esac
    if ! g cat-file -e "$object" 2>/dev/null; then
      echo "workspace.sh: the clone lacks $ref" >&2
      exit 75
    fi
    updates="$updates
update $target $object"
  done <"$in/refs"
  # Your branches that are gone: gone from host/ too. Tags stay, as fetch
  # left them.
  set -f
  for name in $(g for-each-ref --format='%(refname:strip=3)' refs/remotes/host/); do
    cut -d' ' -f2- "$in/refs" | grep -qxF -- "refs/heads/$name" ||
      updates="$updates
delete refs/remotes/host/$name"
  done
  for ref in $(g for-each-ref --format='%(refname)' "$incoming/"); do
    updates="$updates
delete $ref"
  done
  set +f
  printf '%s\n' "$updates" | sed '/^$/d' | g update-ref --stdin
}

take_in() {
  # $1: start or sync. Your branches as host/<branch>, your tags as they are.
  if [ ! -d .git ]; then
    g init --quiet
    report "made the sandbox's clone of your repository"
  fi
  take_refs
  while read -r name url; do
    [ -n "$name" ] || continue
    if g remote get-url "$name" >/dev/null 2>&1; then
      g remote set-url "$name" "$url"
    else
      g remote add "$name" "$url"
    fi
  done <"$in/remotes"

  branch=$(cat "$in/branch")
  current=$(g symbolic-ref --quiet --short HEAD 2>/dev/null || true)
  born=yes
  has HEAD || born=no
  if [ -n "$branch" ] && has "refs/remotes/host/$branch"; then
    theirs="refs/remotes/host/$branch"
    if ! has "refs/heads/$branch"; then
      if [ "$born" = no ] && [ "$current" = "$branch" ]; then
        g update-ref "refs/heads/$branch" "$theirs"
      else
        g branch --quiet --no-track "$branch" "$theirs"
      fi
    elif [ "$(g rev-parse "refs/heads/$branch")" = "$(g rev-parse "$theirs")" ]; then
      :
    elif g merge-base --is-ancestor "refs/heads/$branch" "$theirs"; then
      if elsewhere "$branch"; then
        report "$branch: your newer commits are at host/$branch; it is checked out in another worktree of the sandbox's"
      elif [ "$current" != "$branch" ]; then
        g update-ref "refs/heads/$branch" "$theirs" "$(g rev-parse "refs/heads/$branch")"
        report "$branch: brought up to date with yours"
      elif [ "$1" = start ] && clean; then
        g merge --quiet --ff-only "$theirs"
        report "$branch: brought up to date with yours"
      else
        report "$branch: your newer commits are at host/$branch; the agent rebases or merges them"
      fi
    elif ! g merge-base --is-ancestor "$theirs" "refs/heads/$branch"; then
      report "$branch: you and the agent both committed; yours are at host/$branch, for the agent to rebase onto or merge"
    fi
  fi

  # Your other branches, so the agent can start from them (a workflow
  # branching from dev): made here, and fast-forwarded while the agent hasn't
  # committed on them and no worktree has them checked out. One the agent
  # committed on is its own, and left alone.
  made=0
  moved=0
  set -f
  for other in $(g for-each-ref --format='%(refname:strip=3)' refs/remotes/host/); do
    theirs="refs/remotes/host/$other"
    if [ "$other" = HEAD ] || [ "$other" = "$branch" ]; then
      continue
    elif ! has "refs/heads/$other"; then
      # A new clone's unborn HEAD names a branch: made by the checkout below.
      if [ "$born" = no ] && [ "$other" = "$current" ]; then
        continue
      fi
      g update-ref "refs/heads/$other" "$theirs" ""
      made=$((made + 1))
    elif [ "$other" = "$current" ] || elsewhere "$other"; then
      continue
    else
      mine=$(g rev-parse "refs/heads/$other")
      if [ "$mine" != "$(g rev-parse "$theirs")" ] &&
        g merge-base --is-ancestor "$mine" "$theirs"; then
        g update-ref "refs/heads/$other" "$theirs" "$mine"
        moved=$((moved + 1))
      fi
    fi
  done
  set +f
  [ "$made" = 0 ] || report "made $made of your branches in the sandbox"
  [ "$moved" = 0 ] || report "brought $moved of your branches up to date"

  add_hook
  [ "$1" = start ] || return 0
  if [ "$born" = no ]; then
    if [ -n "$branch" ] && has "refs/heads/$branch"; then
      # -f: a new clone's empty index would otherwise read as everything deleted.
      g checkout --quiet -f "$branch"
    else
      g checkout --quiet --detach "$(cat "$in/head")"
      report "your folder had no branch checked out: the sandbox starts detached at $(cat "$in/head")"
    fi
  elif [ -n "$branch" ] && [ "$current" != "$branch" ] && has "refs/heads/$branch"; then
    if clean; then
      g checkout --quiet "$branch"
      report "switched to $branch, as checked out in your folder"
    else
      report "stayed on ${current:-a detached HEAD}: it has uncommitted changes (your folder is on $branch)"
    fi
  fi
}

# A post-commit hook that asks agbox on your machine to fetch (agbox-fetch),
# unless the clone has a post-commit hook already, or takes its hooks from
# elsewhere (core.hooksPath): the agent's own are never replaced. One the
# agent removed comes back at the next start or sync; one it changed stays.
add_hook() {
  if git config --file .git/config --get core.hooksPath >/dev/null 2>&1; then
    return 0
  fi
  hooks=.git/hooks
  hook="$hooks/post-commit"
  if [ -L .git ] || [ -L "$hooks" ] || [ -e "$hook" ] || [ -L "$hook" ]; then
    return 0
  fi
  mkdir -p "$hooks"
  cat >"$hook" <<'HOOK'
#!/bin/sh
# agbox: fetch this commit to your machine now, as agbox/<branch> there
# (agbox-<main folder>-<hash>/<branch> for a project added to a sandbox).
# Delete the agbox-fetch line to stop it: agbox adds this file back only
# when it is missing.
command -v agbox-fetch >/dev/null 2>&1 && agbox-fetch --background
exit 0
HOOK
  chmod 755 "$hook"
}

copy_in() {
  [ -s "$in/copy-list" ] || return 0
  while read -r entry; do
    [ -n "$entry" ] || continue
    # Whatever the agent left there goes, links included: copied anew.
    rm -rf "./$entry"
    parent=$(dirname "./$entry")
    mkdir -p "$parent"
    cp -R "$in/copy/$entry" "$parent/"
  done <"$in/copy-list"
  report "copied $(wc -l <"$in/copy-list" | tr -d ' ') sandbox.copy entr(ies) in"
}

export_out() {
  if [ ! -d .git ]; then
    report "the sandbox has no clone yet: start it once"
    return 0
  fi
  # No index refresh: the agent may be committing right now, and the
  # index.lock a refresh takes would fail its next command.
  changed=$(g --no-optional-locks status --porcelain 2>/dev/null | wc -l | tr -d ' ')
  if [ "$changed" != 0 ]; then
    on=$(g symbolic-ref --quiet --short HEAD 2>/dev/null || echo "a detached HEAD")
    report "$changed uncommitted change(s) on $on stay in the sandbox: only commits come out"
  fi
  # Only what differs from yours: a branch the agent committed on or made.
  # Your own branches, as the sandbox took them in, stay out.
  set -f
  refs=""
  for name in $(g for-each-ref --format='%(refname:strip=2)' refs/heads/); do
    if ! has "refs/remotes/host/$name" ||
      [ "$(g rev-parse "refs/heads/$name")" != "$(g rev-parse "refs/remotes/host/$name")" ]; then
      refs="$refs refs/heads/$name"
    fi
  done
  if [ -z "$refs" ]; then
    set +f
    report "the sandbox has no commits of its own to fetch"
    return 0
  fi
  # shellcheck disable=SC2086 # one word per ref; globbing is off
  g bundle create --quiet "$out/sandbox.bundle" $refs
  set +f
}

case "$action" in
  start) take_in start; copy_in ;;
  sync-git) take_in sync ;;
  sync-files) copy_in ;;
  export) export_out ;;
  *) echo "workspace.sh: unknown action: $action" >&2; exit 2 ;;
esac
