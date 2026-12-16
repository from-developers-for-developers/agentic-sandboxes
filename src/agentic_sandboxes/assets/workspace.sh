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
clean() { [ -z "$(g status --porcelain --untracked-files=no 2>/dev/null)" ]; }

take_in() {
  # $1: start or sync. Your branches as host/<branch>, your tags as they are.
  if [ ! -d .git ]; then
    g init --quiet
    report "made the sandbox's clone of your repository"
  fi
  g fetch --quiet --prune --no-tags --no-write-fetch-head "$in/host.bundle" \
    '+refs/heads/*:refs/remotes/host/*'
  g fetch --quiet --no-write-fetch-head "$in/host.bundle" '+refs/tags/*:refs/tags/*'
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
      if [ "$current" != "$branch" ]; then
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
  changed=$(g status --porcelain 2>/dev/null | wc -l | tr -d ' ')
  if [ "$changed" != 0 ]; then
    on=$(g symbolic-ref --quiet --short HEAD 2>/dev/null || echo "a detached HEAD")
    report "$changed uncommitted change(s) on $on stay in the sandbox: only commits come out"
  fi
  if [ -z "$(g for-each-ref --count=1 refs/heads)" ]; then
    report "the sandbox has no branches to fetch"
    return 0
  fi
  g bundle create --quiet "$out/sandbox.bundle" --branches
}

case "$action" in
  start) take_in start; copy_in ;;
  sync-git) take_in sync ;;
  sync-files) copy_in ;;
  export) export_out ;;
  *) echo "workspace.sh: unknown action: $action" >&2; exit 2 ;;
esac
