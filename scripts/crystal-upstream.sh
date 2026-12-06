#!/bin/sh
set -eu

case $0 in
  */*) script_dir=${0%/*} ;;
  *) script_dir=. ;;
esac
root=$(CDPATH= cd "$script_dir/.." && pwd -P)
cd "$root"
lock=$root/crystal-upstream.lock
state=$root/.build/crystal-upstream
mutex=$state/mutex
cache=${IYI_CRYSTAL_UPSTREAM_CACHE:-$state/objects.git}
case $cache in
  /* | [A-Za-z]:/*) ;;
  *) cache=$root/$cache ;;
esac

action=${1:-ensure}
if [ "$#" -gt 0 ]; then shift; fi
usage() {
  printf '%s\n' 'usage: crystal-upstream.sh [ensure | restore [path...] | adopt path... | take --all | take path... | init sha | check]' >&2
  exit 2
}
case $action in
  ensure | check) [ "$#" -eq 0 ] || usage ;;
  restore) ;;
  adopt) [ "$#" -gt 0 ] || usage ;;
  take) [ "$#" -gt 0 ] || usage
    if [ "$1" = --all ]; then [ "$#" -eq 1 ] || usage; fi ;;
  init) [ "$#" -eq 1 ] || usage ;;
  *) usage ;;
esac

if [ "$action" = ensure ] && { [ "${IYI_CRYSTAL_UPSTREAM:-}" = off ] || [ ! -f "$lock" ]; }; then
  printf '%s\n' ok
  exit 0
fi

native_dir() {
  (CDPATH= cd "$1" && { pwd -W 2>/dev/null || pwd -P; })
}
gitroot=$(native_dir "$root")
repo=0
gitdir=
if top=$(git -C "$root" rev-parse --show-toplevel 2>/dev/null) &&
   top=$(CDPATH= cd "$top" && pwd -P) && [ "$top" = "$root" ]; then
  repo=1
  gitdir=$(git -C "$root" rev-parse --absolute-git-dir)
fi

mkdir -p "$state"
gitstate=$(native_dir "$state")
index=$gitstate/index
alternates=
if [ "$repo" -eq 0 ]; then
  # The cache is initialized only when an operation needs the objects.
  gitdir=$cache
fi
run_index() {
  GIT_DIR=$gitdir GIT_WORK_TREE=$gitroot GIT_INDEX_FILE=$index \
    GIT_ALTERNATE_OBJECT_DIRECTORIES=$alternates git "$@"
}

fast_path() {
  [ -f "$state/index" ] && [ -f "$state/lock" ] &&
    cmp -s "$lock" "$state/lock" &&
    run_index diff-files --quiet 2>/dev/null
}
if [ "$action" = ensure ] && fast_path; then
  printf '%s\n' ok
  exit 0
fi

acquire() {
  attempts=0
  while ! mkdir "$mutex" 2>/dev/null; do
    if [ "$attempts" -ge 60 ]; then
      printf '%s\n' 'crystal-upstream: timed out waiting for the state lock' >&2
      exit 1
    fi
    attempts=$((attempts + 1))
    sleep 1
  done
  trap 'rm -rf "$mutex"' 0
  trap 'exit 1' 1 2 15
  printf '%s\n' "$$" > "$mutex/pid"
}
acquire
work=$mutex
winwork=$(native_dir "$work")
if [ "$action" = ensure ] && fast_path; then
  printf '%s\n' ok
  exit 0
fi

valid_sha() {
  [ "${#1}" -eq 40 ] || return 1
  case $1 in *[!0-9a-f]*) return 1 ;; esac
}

validate_lock() {
  if [ ! -f "$lock" ]; then
    printf '%s\n' 'crystal-upstream: crystal-upstream.lock is missing' >&2
    return 1
  fi
  LC_ALL=C awk '
    function problem(message) { print "crystal-upstream: " message; bad = 1 }
    /^#/ {
      if (body) problem("comments must precede lock entries")
      if ($0 ~ /^# commit([[:space:]]|$)/) {
        commits++
        if ($1 != "#" || $2 != "commit" || NF != 3 || length($3) != 40 || $3 ~ /[^0-9a-f]/)
          problem("invalid commit line")
      }
      next
    }
    {
      body = 1
      tab = index($0, "\t")
      if (!tab) { problem("invalid lock entry: " $0); next }
      head = substr($0, 1, tab - 1)
      path = substr($0, tab + 1)
      n = split(head, field, " ")
      if (n != 3 || (field[1] != "100644" && field[1] != "100755" && field[1] != "120000") ||
          field[2] != "blob" || length(field[3]) != 40 || field[3] ~ /[^0-9a-f]/ ||
          path == "" || index(path, "\t")) {
        problem("invalid lock entry: " $0)
        next
      }
      if (path !~ /^(src|spec)\// || path ~ /^src\/compiler(\/|$)/ ||
          path ~ /(^|\/)\.\.?($|\/)/ || path ~ /\/\// || path ~ /\/$/)
        problem("out-of-scope lock path: " path)
    }
    END {
      if (commits != 1) problem("lock must have exactly one commit line")
      exit bad
    }
  ' "$lock" >&2 || return 1
  pin=$(awk '$1 == "#" && $2 == "commit" { print $3 }' "$lock")
}

# A cache with no .git is also the repository used by checkout-index.
init_cache() {
  if [ ! -d "$cache/objects" ]; then
    case $cache in */*) cache_parent=${cache%/*} ;; *) cache_parent=. ;; esac
    mkdir -p "$cache_parent"
    if ! git init -q --bare "$cache" >/dev/null 2>&1; then
      printf '%s\n' 'crystal-upstream: could not initialize the object cache' >&2
      return 1
    fi
  fi
  native_cache=$(native_dir "$cache")
  if [ "$repo" -eq 0 ]; then gitdir=$native_cache; fi
}

set_alternate() {
  alternate=$(native_dir "$1")
  # Git parses a quoted entry as one path, including a Windows drive colon.
  case $alternate in
    *:*) alternates=\"$alternate\" ;;
    *) alternates=$alternate ;;
  esac
}

objects() {
  if [ "$repo" -eq 0 ]; then init_cache || return 1; fi
  promisor=
  if [ "$repo" -eq 1 ]; then
    promisor=$(git --git-dir="$gitdir" config --get-regexp '^remote\..*\.promisor$' 2>/dev/null |
      awk 'tolower($2) == "true" { print "yes"; exit }' || :)
    if [ -z "$promisor" ] && git --git-dir="$gitdir" cat-file -e "$pin^{commit}" 2>/dev/null; then
      return 0
    fi
  fi

  sources=${IYI_CRYSTAL_UPSTREAM_SOURCE:-https://github.com/iyilang/iyi.git https://github.com/crystal-lang/crystal.git}
  for source in $sources; do
    [ -d "$source" ] || continue
    if source_git=$(git -C "$source" rev-parse --absolute-git-dir 2>/dev/null) &&
       git --git-dir="$source_git" cat-file -e "$pin^{commit}" 2>/dev/null; then
      common=$(git -C "$source" rev-parse --git-common-dir)
      case $common in /* | [A-Za-z]:/*) ;; *) common=$source/$common ;; esac
      set_alternate "$common/objects"
      return 0
    fi
  done

  init_cache || return 1
  if ! git --git-dir="$native_cache" cat-file -e "$pin^{commit}" 2>/dev/null; then
    for source in $sources; do
      case $source in *://* | *:*) ;; *) continue ;; esac
      for delay in 0 2 5; do
        [ "$delay" -eq 0 ] || sleep "$delay"
        if git --git-dir="$native_cache" fetch -q --no-tags --depth=1 "$source" "$pin" >/dev/null 2>&1 &&
           git --git-dir="$native_cache" cat-file -e "$pin^{commit}" 2>/dev/null; then
          break 2
        fi
      done
    done
  fi
  if ! git --git-dir="$native_cache" cat-file -e "$pin^{commit}" 2>/dev/null; then
    count=$(awk '!/^#/ { n++ } END { print n+0 }' "$lock")
    printf 'crystal-upstream: %s files under src/ and spec/ come from Crystal commit %s, and it could not be fetched.\n' "$count" "$pin" >&2
    printf '%s\n' '  Online, run the same command again. Offline, set IYI_CRYSTAL_UPSTREAM_SOURCE to a git repository that has that commit (a clone of iyilang/iyi or crystal-lang/crystal), or IYI_CRYSTAL_UPSTREAM_CACHE to a cache filled while online.' >&2
    return 1
  fi
  if [ "$repo" -eq 1 ]; then set_alternate "$cache/objects"; fi
}

lock_paths() { awk -F '\t' '!/^#/ { print $2 }' "$1"; }
lock_entries() { awk '!/^#/ { print }' "$1"; }
refresh() { run_index update-index -q --refresh >/dev/null || :; }
edited() { run_index -c core.quotepath=false diff-files --name-only --diff-filter=MT; }
missing() { run_index -c core.quotepath=false diff-files --name-only --diff-filter=D; }
make_index() {
  index=$winwork/new-index
  rm -f "$work/new-index"
  lock_entries "$1" | run_index update-index --index-info
}

show_edits() {
  printf 'crystal-upstream: these files come unchanged from Crystal %s and git does not track them, so an edit to them is in no commit and no CI run sees it:\n' "$pin" >&2
  sed 's/^/  /' "$1" >&2
  printf '%s\n' '  keep an edit:      scripts/crystal-upstream.sh adopt <path>   (iyi tracks the file from then on)' >&2
  printf '%s\n' '  discard the edits: scripts/crystal-upstream.sh restore' >&2
}
refuse() {
  show_edits "$1"
  exit 1
}

block_paths() {
  if [ ! -f "$root/.gitignore" ]; then return 1; fi
  awk '
    $0 == "# BEGIN crystal-upstream" { begin++; if (inside) bad=1; inside=1; next }
    $0 == "# END crystal-upstream" { end++; if (!inside) bad=1; inside=0; next }
    inside { print }
    END { if (begin != 1 || end != 1 || inside || bad) exit 1 }
  ' "$root/.gitignore" > "$1"
}
block_matches() {
  block_paths "$work/block" || return 1
  lock_paths "$lock" | awk '{ print "/" $0 }' > "$work/expected-block"
  cmp -s "$work/block" "$work/expected-block"
}
new_block() {
  lock_paths "$1" | awk '{ print "/" $0 }' > "$work/new-paths"
  awk -v paths="$work/new-paths" '
    $0 == "# BEGIN crystal-upstream" {
      print
      while ((getline path < paths) > 0) print path
      close(paths)
      inside=1
      next
    }
    $0 == "# END crystal-upstream" { inside=0; print; next }
    !inside { print }
  ' "$root/.gitignore" > "$work/new-ignore"
}

if [ "$action" = init ]; then
  if [ -e "$lock" ]; then
    printf '%s\n' 'crystal-upstream: crystal-upstream.lock already exists' >&2
    exit 1
  fi
  valid_sha "$1" || usage
  if [ -f "$root/.gitignore" ] &&
     ! awk '$0 == "# BEGIN crystal-upstream" || $0 == "# END crystal-upstream" { found=1 } END { exit found }' "$root/.gitignore"; then
    printf '%s\n' 'crystal-upstream: .gitignore already contains a crystal-upstream marker' >&2
    exit 1
  fi
  if [ -f "$root/.gitignore" ]; then awk '{ print }' "$root/.gitignore" > "$work/new-ignore"; else : > "$work/new-ignore"; fi
  printf '%s\n' '# BEGIN crystal-upstream' '# END crystal-upstream' >> "$work/new-ignore"
  printf '# Files taken unchanged from Crystal.\n# commit %s\n' "$1" > "$work/new-lock"
  mv "$work/new-ignore" "$root/.gitignore"
  mv "$work/new-lock" "$lock"
  exit 0
fi

validate_lock || exit 1

if [ "$action" = adopt ] || [ "$action" = take ]; then
  if ! block_matches; then
    printf '%s\n' 'crystal-upstream: .gitignore block does not match the lock' >&2
    exit 1
  fi
fi

if [ "$action" = adopt ]; then
  printf '%s\n' "$@" > "$work/requested"
  lock_paths "$lock" > "$work/paths"
  for path do
    if ! awk -v path="$path" '$0 == path { found=1 } END { exit !found }' "$work/paths"; then
      printf 'crystal-upstream: path is not in the lock: %s\n' "$path" >&2
      exit 1
    fi
  done
  awk -F '\t' 'FILENAME == ARGV[1] { requested[$0]=1; next } /^#/ || !($2 in requested) { print }' \
    "$work/requested" "$lock" > "$work/new-lock"
  new_block "$work/new-lock"
  mv "$work/new-ignore" "$root/.gitignore"
  mv "$work/new-lock" "$lock"
  for path do printf "%s: now iyi's. git add %s to track it.\n" "$path" "$path"; done
  exit 0
fi

objects || exit 1

if [ "$action" = take ] || [ "$action" = check ]; then
  run_index -c core.quotepath=false ls-tree -r "$pin" -- src spec > "$work/tree"
  if [ "$repo" -eq 1 ]; then
    git -C "$root" -c core.quotepath=false ls-files -s -- src spec > "$work/tracked"
  else
    : > "$work/tracked"
  fi
  LC_ALL=C awk -F '\t' '
    FILENAME == ARGV[1] {
      split($1, entry, " ")
      if (entry[2] == "blob" && $2 !~ /^src\/compiler(\/|$)/) upstream[$2]=entry[1] " " entry[3]
      next
    }
    {
      split($1, entry, " ")
      if (entry[3] == "0" && ($2 in upstream) && upstream[$2] == entry[1] " " entry[2]) print $2
    }
  ' "$work/tree" "$work/tracked" | LC_ALL=C sort > "$work/identical"
fi

if [ "$action" = take ]; then
  if [ "$repo" -ne 1 ]; then
    printf '%s\n' 'crystal-upstream: take requires a git worktree' >&2
    exit 1
  fi
  git -C "$root" -c core.quotepath=false diff-files --name-only -- src spec | LC_ALL=C sort > "$work/modified"
  comm -23 "$work/identical" "$work/modified" > "$work/eligible"
  if [ "$1" = --all ]; then
    cp "$work/eligible" "$work/requested"
  else
    printf '%s\n' "$@" | LC_ALL=C sort -u > "$work/requested"
    comm -23 "$work/requested" "$work/eligible" > "$work/refused"
    if [ -s "$work/refused" ]; then
      sed 's/^/crystal-upstream: not an unchanged tracked in-scope file: /' "$work/refused" >&2
      exit 1
    fi
  fi
  awk '/^#/ { print }' "$lock" > "$work/new-lock"
  {
    lock_entries "$lock"
    awk -F '\t' 'FILENAME == ARGV[1] { requested[$0]=1; next } $2 in requested { print }' "$work/requested" "$work/tree"
  } | LC_ALL=C sort -t "$(printf '\t')" -k2 >> "$work/new-lock"
  new_block "$work/new-lock"
  if [ -s "$work/requested" ]; then
    git --literal-pathspecs -C "$root" rm -q --cached --pathspec-from-file="$work/requested" >/dev/null
  fi
  mv "$work/new-ignore" "$root/.gitignore"
  mv "$work/new-lock" "$lock"
  count=$(awk 'END { print NR+0 }' "$work/requested")
  printf 'took %s files\n' "$count"
  exit 0
fi

if [ "$action" = check ]; then
  problems=0
  lock_paths "$lock" > "$work/paths"
  LC_ALL=C sort "$work/paths" > "$work/sorted"
  if ! cmp -s "$work/paths" "$work/sorted"; then
    printf '%s\n' 'crystal-upstream: lock paths are not sorted' >&2
    problems=1
  fi
  if ! awk 'seen[$0]++ { print "crystal-upstream: duplicate lock path: " $0; bad=1 } END { exit bad }' "$work/sorted" >&2; then problems=1; fi
  lock_entries "$lock" > "$work/entries"
  if ! awk -F '\t' '
    FILENAME == ARGV[1] { expected[$2]=$0; next }
    expected[$2] != $0 { print "crystal-upstream: lock entry does not match the pin: " $2; bad=1 }
    END { exit bad }
  ' "$work/tree" "$work/entries" >&2; then problems=1; fi
  awk -F '\t' '{ print $2 }' "$work/tracked" | LC_ALL=C sort -u > "$work/tracked-paths"
  LC_ALL=C sort -u "$work/paths" > "$work/unique-paths"
  comm -12 "$work/tracked-paths" "$work/unique-paths" > "$work/locked-tracked"
  if [ -s "$work/locked-tracked" ]; then
    sed 's/^/crystal-upstream: lock path is tracked: /' "$work/locked-tracked" >&2
    problems=1
  fi
  if ! block_matches; then
    printf '%s\n' 'crystal-upstream: .gitignore block does not match the lock' >&2
    problems=1
  fi
  if [ -s "$work/identical" ]; then
    sed 's/^/crystal-upstream: tracked file matches the pin, run take: /' "$work/identical" >&2
    problems=1
  fi
  [ "$problems" -eq 0 ] || exit 1
  printf '%s\n' ok
  exit 0
fi

if [ "$action" = restore ]; then
  lock_paths "$lock" > "$work/paths"
  if [ "$#" -eq 0 ]; then
    cp "$work/paths" "$work/requested"
  else
    printf '%s\n' "$@" | LC_ALL=C sort -u > "$work/requested"
    LC_ALL=C sort -u "$work/paths" > "$work/unique-paths"
    comm -23 "$work/requested" "$work/unique-paths" > "$work/refused"
    if [ -s "$work/refused" ]; then
      sed 's/^/crystal-upstream: path is not in the lock: /' "$work/refused" >&2
      exit 1
    fi
  fi
  make_index "$lock"
  if [ -s "$work/requested" ]; then
    run_index checkout-index -f -u --stdin < "$work/requested"
  fi
  # Preserve the old baseline for paths not restored when the lock changed.
  if [ -f "$state/index" ] && [ -f "$state/lock" ]; then
    awk -F '\t' '
      FILENAME == ARGV[1] { requested[$0]=1; next }
      FILENAME == ARGV[2] { if ($0 !~ /^#/ && $2 in requested) replacement[$2]=$0; next }
      /^#/ { print; next }
      $2 in replacement { print replacement[$2]; next }
      { print }
    ' "$work/requested" "$lock" "$state/lock" > "$work/restored-lock"
    make_index "$work/restored-lock"
    refresh
    mv "$work/new-index" "$state/index"
    cp "$work/restored-lock" "$state/lock"
  fi
  printf '%s\n' ok
  exit 0
fi

# Keep the prior index until every edit has been classified.
: > "$work/old-edits"
: > "$work/old-paths"
if [ -f "$state/index" ] && [ -f "$state/lock" ]; then
  index=$gitstate/index
  refresh
  edited > "$work/old-edits"
  lock_paths "$state/lock" > "$work/old-paths"
fi
make_index "$lock"
refresh
edited > "$work/new-edits"
lock_entries "$lock" > "$work/new-entries"
if [ -f "$state/lock" ] && [ -f "$state/index" ]; then
  lock_entries "$state/lock" > "$work/old-entries"
else
  : > "$work/old-entries"
fi
awk -F '\t' '
  FILENAME == ARGV[1] { old[$2]=$0; next }
  ($2 in old) && old[$2] != $0 { print $2 }
' "$work/old-entries" "$work/new-entries" > "$work/changed"
awk '
  FILENAME == ARGV[1] { changed[$0]=1; next }
  FILENAME == ARGV[2] { edited[$0]=1; next }
  ($0 in changed) && !($0 in edited) { print }
' "$work/changed" "$work/old-edits" "$work/new-edits" > "$work/force"
LC_ALL=C sort "$work/new-edits" > "$work/new-edits-sorted"
LC_ALL=C sort "$work/force" > "$work/force-sorted"
comm -23 "$work/new-edits-sorted" "$work/force-sorted" > "$work/user-edits"
if [ -s "$work/user-edits" ]; then
  if [ "${IYI_CRYSTAL_UPSTREAM_EDITS:-}" = keep ]; then
    printf '%s\n' 'crystal-upstream: warning: keeping edits to untracked upstream files' >&2
    show_edits "$work/user-edits"
  else
    refuse "$work/user-edits"
  fi
fi
if [ -s "$work/force" ]; then
  run_index checkout-index -f -u --stdin < "$work/force"
fi
missing > "$work/missing"
if [ -s "$work/missing" ]; then
  run_index checkout-index -q -u --stdin < "$work/missing"
  while IFS= read -r path; do touch -h -r "$lock" "$path"; done < "$work/missing"
fi
refresh
missing > "$work/still-missing"
if [ -s "$work/still-missing" ]; then
  printf '%s\n' 'crystal-upstream: could not write every file the lock lists' >&2
  exit 1
fi
mv "$work/new-index" "$state/index"
cp "$lock" "$state/lock"
printf '%s\n' ok
