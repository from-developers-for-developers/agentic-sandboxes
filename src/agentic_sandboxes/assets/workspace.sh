#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# agbox's workspace helper (see workspace.py): the git work in the volume that
# holds the sandbox's clone. agbox runs it in a container of the
# sandbox's image with no network, the volume mounted at the folder's path
# ($AGBOX_WORKSPACE), what goes in read-only at /run/agbox-workspace/in and a
# folder for what comes out at /run/agbox-workspace/out.
#
#   start        take your commits in, follow your branch, bring your
#                uncommitted work in, copy sandbox.copy
#   sync-git     take your commits in, leaving the agent's checkout alone
#   sync-files   copy sandbox.copy again
#   folders      make room for the folders of its own the sandbox mounts in the
#                clone (sandbox.folders), right before it starts
#   export-files the files of sandbox.copy and the shared folder, as they are
#                in the clone
#   merge-files  your files of the shared folder, one by one (shared.py)
#   export       bundle the agent's branches for `agbox pull`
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
# The clone is the agent's: never run a hook, fsmonitor, filter, merge or
# diff driver it may have set. Each driver its config names (includes too) is
# blanked on every git command here; a name git -c can't carry stops it.
drivers=$(git -c core.hooksPath=/dev/null config --name-only --get-regexp \
  '^(filter|merge|diff)\..*\.(clean|smudge|process|driver|textconv|command)$' \
  2>/dev/null || true)
case $drivers in
*=*)
  echo "agbox: a git driver name in the clone holds '=': not touched" >&2
  exit 1
  ;;
esac
g() {
  set -f
  _ifs=$IFS
  IFS='
'
  for _key in $drivers; do set -- -c "$_key=" "$@"; done
  IFS=$_ifs
  set +f
  git -c core.hooksPath=/dev/null -c core.fsmonitor=false "$@"
}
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

# Your uncommitted work: in/uncommitted.patch, made by git on your machine
# (`git diff HEAD --binary` of the files its index holds, never an untracked
# one; hidden paths left out). It goes onto the agent's branch at a start
# only while the agent has changed nothing there: the branch is at your
# commit and its working tree holds nothing but what agbox put there at the
# last start (.git/agbox-uncommitted remembers that: the commit, the working
# tree as a tree object, the branch). That is taken out again first, so your commits can
# fast-forward the branch and your work of now goes in in its place.
mark=.git/agbox-uncommitted
# The paths the sandbox mounts over, NUL-separated: Docker makes those
# missing in the clone, so they never count as the agent's changes.
mounted=.git/agbox-mountpoints
# A copy of the clone's index, for the trees below: the clone's own index is
# never locked or changed by them.
scratch="$dir/.git/agbox-index"
ours=no

# The working tree as a tree object: tracked files and the untracked ones
# git doesn't ignore, the paths the sandbox mounts over as HEAD has them.
scratch_git() (
  GIT_INDEX_FILE="$scratch"
  export GIT_INDEX_FILE
  g "$@"
)
worktree_tree() {
  rm -f "$scratch"
  if [ -f .git/index ] && [ ! -L .git/index ]; then
    cp .git/index "$scratch" || return 1
  else
    scratch_git read-tree HEAD || return 1
  fi
  scratch_git add -A >/dev/null 2>&1 || return 1
  if [ -s "$mounted" ] && [ ! -L "$mounted" ]; then
    scratch_git --literal-pathspecs reset -q HEAD --pathspec-file-nul \
      --pathspec-from-file="$mounted" >/dev/null 2>&1 || true
  fi
  scratch_git write-tree || return 1
  rm -f "$scratch"
}

# Whether the clone is as the last start left it: $1, its working tree now.
as_left() {
  [ -f "$mark" ] && [ ! -L "$mark" ] && [ -n "$1" ] || return 1
  { read -r left_commit && read -r left_tree && read -r left_branch; } <"$mark" ||
    return 1
  [ "$left_commit" = "$(g rev-parse HEAD)" ] && [ "$left_tree" = "$1" ] &&
    [ "$left_branch" = "$(g symbolic-ref --quiet --short HEAD 2>/dev/null || true)" ]
}

# Before a start moves anything: what the last start brought in, taken out
# while the agent changed nothing since; ours=yes when the working tree is
# then the commit's, nothing of the agent's in it.
take_ours_out() {
  if [ ! -d .git ] || ! has HEAD; then
    ours=yes
    return 0
  fi
  now=$(worktree_tree) || now=""
  if as_left "$now" && scratch_git read-tree "$now" &&
    scratch_git update-index -q --refresh &&
    scratch_git read-tree -m -u "$now" HEAD && g reset -q; then
    ours=yes
  elif [ -n "$now" ] && [ "$now" = "$(g rev-parse 'HEAD^{tree}')" ]; then
    ours=yes
  fi
  rm -f "$mark"
}

bring_yours_in() {
  patch="$in/uncommitted.patch"
  [ -s "$patch" ] || return 0
  branch=$(cat "$in/branch")
  head=$(cat "$in/head")
  current=$(g symbolic-ref --quiet --short HEAD 2>/dev/null || true)
  not="your uncommitted changes were not brought in"
  if [ "$ours" != yes ]; then
    report "$not: the agent has its own changes on ${current:-a detached HEAD}"
  elif [ -z "$branch" ]; then
    report "$not: your folder has no branch checked out"
  elif [ "$current" != "$branch" ]; then
    report "$not: the sandbox is on ${current:-a detached HEAD}, not $branch"
  elif [ "$(g rev-parse HEAD)" != "$head" ]; then
    if g merge-base --is-ancestor "$head" HEAD 2>/dev/null; then
      report "$not: the agent has its own commits on $branch"
    else
      report "$not: $branch in the sandbox is not at your commit"
    fi
  elif g apply --whitespace=nowarn "$patch" 2>/dev/null; then
    report "$branch: your uncommitted changes brought in"
  else
    report "$not: they don't apply to $branch in the sandbox"
  fi
}

# After a start: what it left in the working tree, remembered while that is
# agbox's alone (your uncommitted work, sandbox.copy).
remember_ours() {
  rm -f "$mark" "$mounted"
  if [ -s "$in/mountpoints" ]; then
    tr '\n' '\0' <"$in/mountpoints" >"$mounted"
  fi
  [ "$ours" = yes ] && has HEAD || return 0
  now=$(worktree_tree) || return 0
  current=$(g symbolic-ref --quiet --short HEAD 2>/dev/null || true)
  printf '%s\n%s\n%s\n' "$(g rev-parse HEAD)" "$now" "$current" >"$mark"
}

# The entries of in/copy-list, from in/copy.
copy_in() {
  list="$in/copy-list"
  [ -s "$list" ] || return 0
  while read -r entry; do
    [ -n "$entry" ] || continue
    # Whatever the agent left there goes, links included: copied anew.
    rm -rf "./$entry"
    parent=$(dirname "./$entry")
    mkdir -p "$parent"
    cp -R "$in/copy/$entry" "$parent/"
  done <"$list"
  report "copied $(wc -l <"$list" | tr -d ' ') sandbox.copy entr(ies) in"
}

# The folder you exchange files with the agent in (in/shared): there from the
# start, and left out by git. Never made through a link of the agent's.
make_shared() {
  [ -s "$in/shared" ] || return 0
  shared=$(cat "$in/shared")
  no_link "$shared/x" || return 0
  mkdir -p "./$shared" 2>/dev/null || return 0
  exclude "$shared"
}

# git leaves the folder $1 out, unless the agent made a link of the file.
exclude() {
  if [ -L .git ] || [ -L .git/info ] || [ -L .git/info/exclude ]; then
    return 0
  fi
  grep -qxF -- "/$1/" .git/info/exclude 2>/dev/null && return 0
  mkdir -p .git/info
  printf '\n/%s/\n' "$1" >>.git/info/exclude
}

# The folders the sandbox mounts its own over (in/folders), each a real one all
# the way: through a link the agent left, Docker would put the mount, which the
# agent writes in, anywhere in the container, over its programs too. What is in
# the way is moved aside, never deleted.
make_folders() {
  [ -s "$in/folders" ] || return 0
  while read -r state path; do
    [ -n "$path" ] || continue
    rest=$path
    at=.
    while [ -n "$rest" ]; do
      at="$at/${rest%%/*}"
      case "$rest" in
        */*) rest=${rest#*/} ;;
        *) rest="" ;;
      esac
      if [ -L "$at" ] || { [ -e "$at" ] && [ ! -d "$at" ]; }; then
        aside="$at.aside-$(date +%s)-$$"
        mv "$at" "$aside"
        report "$path: ${at#./} was not a folder; moved to ${aside#./}"
      fi
      [ -d "$at" ] || mkdir "$at"
    done
    if [ "$state" = new ] && [ -n "$(ls -A "./$path")" ]; then
      report "$path: what the clone held there is covered by the sandbox's own folder, which starts empty"
    fi
    exclude "$path"
  done <"$in/folders"
}

# Whether no folder on the way to $1 is a link.
no_link() {
  _step=$(dirname "$1")
  while [ "$_step" != . ] && [ "$_step" != / ]; do
    [ ! -L "./$_step" ] || return 1
    _step=$(dirname "$_step")
  done
}

sha() { { sha256sum <"$1" 2>/dev/null || shasum -a 256 <"$1"; } | cut -c1-64; }

# Whether the clone's file $2 still is what agbox saw: hash $1, or - for none.
still() {
  no_link "$2" || return 1
  if [ "$1" = - ]; then
    [ ! -e "./$2" ] && [ ! -L "./$2" ]
  else
    [ -f "./$2" ] && [ ! -L "./$2" ] && [ "$(sha "./$2")" = "$1" ]
  fi
}

# Each file whole or not at all, and none the agent changed since agbox
# looked; those done go to out/merged.
merge_files() {
  while IFS= read -r line; do
    path=${line#* }
    still "${line%% *}" "$path" || continue
    parent=$(dirname "./$path")
    mkdir -p "$parent" 2>/dev/null || continue
    new=$(mktemp "$parent/.agbox-XXXXXX") || continue
    if cp -p "$in/copy/$path" "$new" && mv -f "$new" "./$path"; then
      printf '%s\n' "$path" >>"$out/merged"
    else
      rm -f "$new"
    fi
  done <"$in/merge"
  while IFS= read -r line; do
    path=${line#* }
    still "${line%% *}" "$path" || continue
    rm -f "./$path" && printf '%s\n' "$path" >>"$out/merged"
  done <"$in/remove"
}

# As one archive, which agbox reads and never extracts.
export_files() {
  [ -s "$in/copy-list" ] || return 0
  set --
  while read -r entry; do
    [ -n "$entry" ] || continue
    if [ -e "./$entry" ] || [ -L "./$entry" ]; then
      set -- "$@" "./$entry"
    fi
  done <"$in/copy-list"
  [ $# -gt 0 ] || return 0
  # Cut one byte over the limit, which agbox then refuses: a sparse file takes
  # no room in the clone, and all of its size in the archive.
  limit=$(cat "$in/limit")
  # 1: a file changed while it was read (the agent may be at work).
  { tar -cf - "$@" || [ $? = 1 ] || : >"$out/failed"; } |
    head -c $((limit + 1)) >"$out/copy.tar"
  if [ "$(wc -c <"$out/copy.tar")" -le "$limit" ] && [ -e "$out/failed" ]; then
    exit 1
  fi
}

export_out() {
  if [ ! -d .git ]; then
    report "the sandbox has no clone yet: start it once"
    return 0
  fi
  # No index refresh: the agent may be committing right now, and the
  # index.lock a refresh takes would fail its next command.
  changed=$(g --no-optional-locks status --porcelain 2>/dev/null | wc -l | tr -d ' ')
  # Your own uncommitted work, as the start brought it in, is not the agent's.
  if [ "$changed" != 0 ] && as_left "$(worktree_tree || true)"; then
    changed=0
  fi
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
  start)
    take_ours_out
    rm -f "$scratch"
    take_in start
    bring_yours_in
    copy_in
    make_shared
    remember_ours
    ;;
  sync-git)
    take_in sync
    make_shared
    if [ -s "$in/uncommitted.patch" ]; then
      report "your uncommitted changes come in at the sandbox's next start, not during a session"
    fi
    ;;
  sync-files) copy_in ;;
  folders) make_folders ;;
  export-files) export_files ;;
  merge-files) merge_files ;;
  export) export_out ;;
  *) echo "workspace.sh: unknown action: $action" >&2; exit 2 ;;
esac
