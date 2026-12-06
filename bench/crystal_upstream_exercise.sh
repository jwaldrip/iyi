#!/bin/sh
set -eu

case $0 in */*) here=${0%/*} ;; *) here=. ;; esac
root=$(CDPATH= cd "$here/.." && pwd -P)
tool=${1:-$root/scripts/crystal-upstream.sh}
tool_shell=${2:-/bin/sh}
tool_option=${3:-}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/crystal-upstream-exercise.XXXXXX")
cleanup() {
  result=$?
  trap - 0
  if [ "$result" -ne 0 ] && [ ! -e "$tmp/failure-reported" ]; then
    printf 'FAIL %s %s: unexpected exit %s\n' "${number:-0}" "${name:-setup}" "$result"
  fi
  rm -rf "$tmp"
  [ "$result" -eq 0 ] || exit 1
}
trap cleanup 0
trap 'exit 1' 1 2 15
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
real_git=$(command -v git)
export real_git
source_repo=$tmp/source
number=0
fixture_number=0
status=0

scenario() { number=$((number + 1)); name=$1; }
pass() { printf 'PASS %s %s\n' "$number" "$name"; }
fail() {
  observed=$(awk '{ if (NR > 1) printf " | "; printf "%s", $0 }' "$tmp/out" "$tmp/err" 2>/dev/null || :)
  : > "$tmp/failure-reported"
  printf 'FAIL %s %s: %s (exit %s; %s)\n' "$number" "$name" "$1" "$status" "$observed"
  exit 1
}
run() (
  cd "$repo"
  IYI_CRYSTAL_UPSTREAM_SOURCE=${IYI_CRYSTAL_UPSTREAM_SOURCE-$source_repo}
  export IYI_CRYSTAL_UPSTREAM_SOURCE
  if [ -n "$tool_option" ]; then
    "$tool_shell" "$tool_option" scripts/crystal-upstream.sh "$@"
  else
    "$tool_shell" scripts/crystal-upstream.sh "$@"
  fi
)
capture() {
  status=0
  run "$@" > "$tmp/out" 2> "$tmp/err" || status=$?
}
expect_ok() {
  capture "$@"
  [ "$status" -eq 0 ] || fail 'expected success'
  [ "$(awk 'NR == 1 { print } END { if (NR != 1) print "extra output" }' "$tmp/out")" = ok ] || fail 'expected only ok on stdout'
}
expect_error() {
  capture "$@"
  [ "$status" -eq 1 ] || fail 'expected exit 1'
  [ ! -s "$tmp/out" ] || fail 'expected empty stdout'
}
fixture() {
  fixture_number=$((fixture_number + 1))
  repo=$tmp/repo$fixture_number
  mkdir -p "$repo"
  git -c init.defaultBranch=main init -q "$repo"
  git -C "$repo" fetch -q "$source_repo" "$pin"
  git -C "$repo" checkout -q --detach FETCH_HEAD
  mkdir -p "$repo/scripts"
  cp "$tool" "$repo/scripts/crystal-upstream.sh"
  printf '%s\n' 'fork version' > "$repo/src/changed.cr"
  git -C "$repo" add src/changed.cr
  printf '%s\n' 'local edit' > "$repo/src/dirty.cr"
}
ready() {
  fixture
  capture init "$pin"
  [ "$status" -eq 0 ] || fail 'fixture init failed'
  capture take --all
  [ "$status" -eq 0 ] || fail 'fixture take failed'
  git -C "$repo" add src/dirty.cr
  expect_ok check
  expect_ok ensure
}
check_problem() {
  expected=$1
  expect_error check
  grep -F -q "$expected" "$tmp/err" || fail "missing diagnostic: $expected"
}
copy_baseline() {
  cp "$repo/crystal-upstream.lock" "$tmp/baseline-lock"
  cp "$repo/.gitignore" "$tmp/baseline-ignore"
}
restore_baseline() {
  cp "$tmp/baseline-lock" "$repo/crystal-upstream.lock"
  cp "$tmp/baseline-ignore" "$repo/.gitignore"
}
sync_block() {
  printf '%s\n' 'notes' '# BEGIN crystal-upstream' > "$repo/.gitignore"
  awk -F '\t' '!/^#/ { print "/" $2 }' "$repo/crystal-upstream.lock" >> "$repo/.gitignore"
  printf '%s\n' '# END crystal-upstream' >> "$repo/.gitignore"
}
new_pin_lock() {
  new_a=$(git -C "$source_repo" ls-tree "$pin2" -- src/a.cr)
  new_b=$(git -C "$source_repo" ls-tree "$pin2" -- src/b.cr)
  awk -F '\t' -v pin="$pin2" -v a="$new_a" -v b="$new_b" '
    /^# commit / { print "# commit " pin; next }
    $2 == "src/a.cr" { print a; next }
    $2 == "src/b.cr" { print b; next }
    { print }
  ' "$repo/crystal-upstream.lock" > "$tmp/new-lock"
  cp "$tmp/new-lock" "$repo/crystal-upstream.lock"
  touch -t 200101010101 "$repo/crystal-upstream.lock"
}

mkdir -p "$source_repo/src/compiler" "$source_repo/spec" "$source_repo/doc"
git -c init.defaultBranch=main init -q "$source_repo"
printf '%s\n' 'alpha original' > "$source_repo/src/a.cr"
printf '%s\n' 'beta original' > "$source_repo/src/b.cr"
printf '%s\n' '#!/bin/sh' 'exit 0' > "$source_repo/src/exec.sh"
chmod +x "$source_repo/src/exec.sh"
ln -s a.cr "$source_repo/src/link.cr"
printf '%s\n' 'upstream version' > "$source_repo/src/changed.cr"
printf '%s\n' 'upstream dirty file' > "$source_repo/src/dirty.cr"
printf '%s\n' 'compiler stays tracked' > "$source_repo/src/compiler/own.cr"
printf '%s\n' 'upstream spec' > "$source_repo/spec/z_spec.cr"
printf '%s\n' 'documentation stays tracked' > "$source_repo/doc/own.md"
printf '%s\n' 'notes' > "$source_repo/.gitignore"
git -C "$source_repo" add .
git -C "$source_repo" -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm initial
pin=$(git -C "$source_repo" rev-parse HEAD)
printf '%s\n' 'alpha upstream update' > "$source_repo/src/a.cr"
printf '%s\n' 'beta upstream update' > "$source_repo/src/b.cr"
git -C "$source_repo" add src/a.cr src/b.cr
git -C "$source_repo" -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm update
pin2=$(git -C "$source_repo" rev-parse HEAD)

fixture
scenario 'no lock is inert'
expect_ok
[ ! -e "$repo/.build" ] && [ ! -e "$repo/crystal-upstream.lock" ] || fail 'ensure wrote state'
pass

scenario 'off is inert with a lock'
printf '%s\n' '# invalid lock' > "$repo/crystal-upstream.lock"
(IYI_CRYSTAL_UPSTREAM=off expect_ok ensure)
[ ! -e "$repo/.build" ] && [ "$(awk 'NR == 1 { print }' "$repo/crystal-upstream.lock")" = '# invalid lock' ] || fail 'off wrote state or changed the lock'
rm "$repo/crystal-upstream.lock"
pass

scenario 'init and duplicate init refusal'
capture init "$pin"
[ "$status" -eq 0 ] && [ ! -s "$tmp/out" ] || fail 'init failed'
expect_error init "$pin"
grep -Fq 'already exists' "$tmp/err" || fail 'missing existing-lock diagnostic'
pass

scenario 'take all leaves edits and out-of-scope files'
capture take --all
[ "$status" -eq 0 ] && [ "$(awk 'NR == 1 { print }' "$tmp/out")" = 'took 5 files' ] || fail 'unexpected take result'
for path in src/a.cr src/b.cr src/exec.sh src/link.cr spec/z_spec.cr; do
  ! git -C "$repo" ls-files --error-unmatch "$path" >/dev/null 2>&1 || fail "still tracked: $path"
  [ -e "$repo/$path" ] || [ -L "$repo/$path" ] || fail "removed from disk: $path"
done
for path in src/changed.cr src/dirty.cr src/compiler/own.cr doc/own.md; do
  git -C "$repo" ls-files --error-unmatch "$path" >/dev/null 2>&1 || fail "lost tracked file: $path"
done
[ "$(awk 'NR == 1 { print }' "$repo/src/dirty.cr")" = 'local edit' ] || fail 'changed local edit'
pass

scenario 'check catches a tracked identical file'
check_problem 'tracked file matches the pin, run take: src/dirty.cr'
git -C "$repo" add src/dirty.cr
expect_ok check
pass

scenario 'missing files keep lock time and modes'
touch -t 200101010101 "$repo/crystal-upstream.lock"
rm "$repo/src/a.cr" "$repo/src/exec.sh" "$repo/src/link.cr" "$repo/spec/z_spec.cr"
expect_ok ensure
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'alpha original' ] || fail 'missing file content differs'
[ -L "$repo/src/link.cr" ] && [ "$(readlink "$repo/src/link.cr")" = a.cr ] || fail 'symlink was not restored'
[ -x "$repo/src/exec.sh" ] || fail 'executable bit was not restored'
[ ! "$repo/src/a.cr" -nt "$repo/crystal-upstream.lock" ] && [ ! "$repo/crystal-upstream.lock" -nt "$repo/src/a.cr" ] || fail 'missing file mtime differs from lock'
pass

scenario 'second ensure uses fast path'
mkdir -p "$tmp/fast-bin"
cat > "$tmp/fast-bin/git" <<'FAST'
#!/bin/sh
for arg do
  case $arg in cat-file|fetch|checkout-index|update-index) exit 66 ;; esac
done
exec "$real_git" "$@"
FAST
chmod +x "$tmp/fast-bin/git"
(PATH="$tmp/fast-bin:$PATH" expect_ok ensure)
pass

scenario 'edit refused'
printf '%s\n' 'edited by contributor' > "$repo/src/a.cr"
expect_error ensure
grep -Fq "crystal-upstream: these files come unchanged from Crystal $pin and git does not track them, so an edit to them is in no commit and no CI run sees it:" "$tmp/err" || fail 'missing refusal message'
grep -Fq 'scripts/crystal-upstream.sh adopt <path>' "$tmp/err" || fail 'missing adopt command'
grep -Fq 'scripts/crystal-upstream.sh restore' "$tmp/err" || fail 'missing restore command'
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'edited by contributor' ] || fail 'edit was overwritten'
pass

scenario 'edit refused after state removal'
rm -rf "$repo/.build/crystal-upstream"
expect_error ensure
grep -Fq 'src/a.cr' "$tmp/err" || fail 'missing edited path'
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'edited by contributor' ] || fail 'edit was overwritten after state removal'
pass

scenario 'keep permits edits with a warning'
(IYI_CRYSTAL_UPSTREAM_EDITS=keep expect_ok ensure)
grep -Fq 'warning:' "$tmp/err" || fail 'missing warning'
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'edited by contributor' ] || fail 'keep overwrote the edit'
pass

scenario 'restore one and all with fresh times'
expect_ok restore src/a.cr
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'alpha original' ] || fail 'restore did not write the pin'
[ "$repo/src/a.cr" -nt "$repo/crystal-upstream.lock" ] || fail 'restore kept the old mtime'
printf '%s\n' 'another edit' > "$repo/src/b.cr"
expect_ok restore
[ "$(awk 'NR == 1 { print }' "$repo/src/b.cr")" = 'beta original' ] || fail 'restore all missed an edit'
expect_ok ensure
pass

scenario 'restore and adopt refuse unknown paths'
expect_error restore src/missing.cr
grep -Fq 'path is not in the lock: src/missing.cr' "$tmp/err" || fail 'missing restore refusal'
expect_error adopt src/missing.cr
grep -Fq 'path is not in the lock: src/missing.cr' "$tmp/err" || fail 'missing adopt refusal'
pass

scenario 'adopt preserves the file and changes both lists'
printf '%s\n' 'iyi version' > "$repo/src/b.cr"
capture adopt src/b.cr
[ "$status" -eq 0 ] && [ "$(awk 'NR == 1 { print }' "$tmp/out")" = "src/b.cr: now iyi's. git add src/b.cr to track it." ] || fail 'unexpected adopt result'
! grep -Fq 'src/b.cr' "$repo/crystal-upstream.lock" || fail 'adopt left the lock entry'
! grep -Fxq '/src/b.cr' "$repo/.gitignore" || fail 'adopt left the ignore entry'
[ "$(awk 'NR == 1 { print }' "$repo/src/b.cr")" = 'iyi version' ] || fail 'adopt changed the file'
git -C "$repo" add src/b.cr
expect_ok ensure
expect_ok check
pass

scenario 'take selected files and refuse nonmatches'
fixture
capture init "$pin"
[ "$status" -eq 0 ] || fail 'init failed'
capture take src/a.cr
[ "$status" -eq 0 ] && [ "$(awk 'NR == 1 { print }' "$tmp/out")" = 'took 1 files' ] || fail 'selected take failed'
expect_error take src/dirty.cr
grep -Fq 'not an unchanged tracked in-scope file: src/dirty.cr' "$tmp/err" || fail 'dirty file was not refused'
expect_error take src/changed.cr
grep -Fq 'not an unchanged tracked in-scope file: src/changed.cr' "$tmp/err" || fail 'staged change was not refused'
expect_error take src/compiler/own.cr
grep -Fq 'not an unchanged tracked in-scope file: src/compiler/own.cr' "$tmp/err" || fail 'compiler path was not refused'
expect_error take doc/own.md
grep -Fq 'not an unchanged tracked in-scope file: doc/own.md' "$tmp/err" || fail 'documentation path was not refused'
git -C "$repo" ls-files --error-unmatch src/dirty.cr src/changed.cr src/compiler/own.cr doc/own.md >/dev/null 2>&1 || fail 'refused file was untracked'
pass

scenario 'changed pin rewrites an unchanged old blob'
ready
new_pin_lock
expect_ok ensure
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'alpha upstream update' ] || fail 'changed pin did not update the file'
[ "$(awk 'NR == 1 { print }' "$repo/src/b.cr")" = 'beta upstream update' ] || fail 'changed pin did not update the second file'
[ "$repo/src/a.cr" -nt "$repo/crystal-upstream.lock" ] || fail 'changed entry did not get a fresh mtime'
expect_ok check
pass

scenario 'changed pin refuses a local edit'
ready
printf '%s\n' 'local change survives' > "$repo/src/a.cr"
new_pin_lock
expect_error ensure
grep -Fq 'src/a.cr' "$tmp/err" || fail 'missing edited path'
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'local change survives' ] || fail 'changed pin overwrote a local edit'
[ "$(awk 'NR == 1 { print }' "$repo/src/b.cr")" = 'beta original' ] || fail 'refusal changed another file'
pass

scenario 'partial restore preserves another changed entry baseline'
ready
printf '%s\n' 'local change survives' > "$repo/src/a.cr"
new_pin_lock
expect_ok restore spec/z_spec.cr
expect_error ensure
grep -Fq 'src/a.cr' "$tmp/err" || fail 'partial restore lost the old baseline'
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'local change survives' ] || fail 'partial restore changed another file'
expect_ok restore src/a.cr
expect_ok ensure
[ "$(awk 'NR == 1 { print }' "$repo/src/b.cr")" = 'beta upstream update' ] || fail 'partial restore lost the other upstream change'
pass

scenario 'restore preserves other edits after state removal'
ready
printf '%s\n' 'first local edit' > "$repo/src/a.cr"
printf '%s\n' 'second local edit' > "$repo/src/b.cr"
rm -rf "$repo/.build/crystal-upstream"
expect_ok restore src/a.cr
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'alpha original' ] || fail 'restore did not recover the selected file'
expect_error ensure
grep -Fq 'src/b.cr' "$tmp/err" || fail 'restore hid the other edit'
[ "$(awk 'NR == 1 { print }' "$repo/src/b.cr")" = 'second local edit' ] || fail 'restore changed the other edit'
pass

scenario 'changed link and executable are refused'
ready
rm "$repo/src/link.cr"
ln -s b.cr "$repo/src/link.cr"
expect_error ensure
grep -Fq 'src/link.cr' "$tmp/err" || fail 'changed link was not refused'
expect_ok restore src/link.cr
chmod -x "$repo/src/exec.sh"
expect_error ensure
grep -Fq 'src/exec.sh' "$tmp/err" || fail 'changed mode was not refused'
expect_ok restore src/exec.sh
rm "$repo/src/a.cr"
ln -s b.cr "$repo/src/a.cr"
expect_error ensure
grep -Fq 'src/a.cr' "$tmp/err" || fail 'changed file type was not refused'
pass

scenario 'local repository objects precede the cache and source'
ready
rm -rf "$repo/.build/crystal-upstream"
rm "$repo/src/a.cr"
(IYI_CRYSTAL_UPSTREAM_SOURCE="$tmp/absent" IYI_CRYSTAL_UPSTREAM_CACHE="$tmp/unneeded-cache.git" expect_ok ensure)
[ ! -e "$tmp/unneeded-cache.git" ] || fail 'full repository unnecessarily created a cache'
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'alpha original' ] || fail 'repository did not supply the file'
pass

scenario 'promisor repository uses another object source'
ready
git -C "$repo" config remote.fixture.promisor true
rm -rf "$repo/.build/crystal-upstream"
rm "$repo/src/a.cr"
(IYI_CRYSTAL_UPSTREAM_SOURCE="$tmp/absent" IYI_CRYSTAL_UPSTREAM_CACHE="$tmp/promisor-cache.git" expect_error ensure)
grep -Fq 'could not be fetched' "$tmp/err" || fail 'promisor repository was trusted as a complete source'
(IYI_CRYSTAL_UPSTREAM_SOURCE="$source_repo" IYI_CRYSTAL_UPSTREAM_CACHE="$tmp/promisor-cache.git" expect_ok ensure)
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'alpha original' ] || fail 'local alternate did not serve the promisor repository'
pass

scenario 'cache serves a tree with no git directory'
ready
archive=$tmp/archive
mkdir -p "$archive/scripts"
cp "$tool" "$archive/scripts/crystal-upstream.sh"
cp "$repo/crystal-upstream.lock" "$archive/crystal-upstream.lock"
cp "$repo/.gitignore" "$archive/.gitignore"
cache=$tmp/ready-cache.git
git -c init.defaultBranch=main init -q --bare "$cache"
git --git-dir="$cache" fetch -q "$source_repo" "$pin"
repo=$archive
(IYI_CRYSTAL_UPSTREAM_SOURCE="$tmp/absent" IYI_CRYSTAL_UPSTREAM_CACHE="$cache" expect_ok ensure)
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'alpha original' ] || fail 'cache did not restore the file'
[ -L "$repo/src/link.cr" ] && [ -x "$repo/src/exec.sh" ] || fail 'cache lost file modes'
pass

scenario 'local source supplies objects to another repository'
ready
archive=$tmp/local-source
mkdir -p "$archive/scripts"
git -c init.defaultBranch=main init -q "$archive"
cp "$tool" "$archive/scripts/crystal-upstream.sh"
cp "$repo/crystal-upstream.lock" "$archive/crystal-upstream.lock"
cp "$repo/.gitignore" "$archive/.gitignore"
repo=$archive
(IYI_CRYSTAL_UPSTREAM_SOURCE="$source_repo" IYI_CRYSTAL_UPSTREAM_CACHE="$tmp/unused-cache.git" expect_ok ensure)
[ ! -e "$tmp/unused-cache.git" ] || fail 'local source unnecessarily filled the cache'
[ "$(awk 'NR == 1 { print }' "$repo/src/a.cr")" = 'alpha original' ] || fail 'local source did not restore the file'
pass

scenario 'URL source fills a custom cache'
ready
archive=$tmp/url-source
mkdir -p "$archive/scripts"
cp "$tool" "$archive/scripts/crystal-upstream.sh"
cp "$repo/crystal-upstream.lock" "$archive/crystal-upstream.lock"
cp "$repo/.gitignore" "$archive/.gitignore"
repo=$archive
cache=$tmp/custom-cache.git
(IYI_CRYSTAL_UPSTREAM_SOURCE="file://$source_repo" IYI_CRYSTAL_UPSTREAM_CACHE="$cache" expect_ok ensure)
git --git-dir="$cache" cat-file -e "$pin^{commit}" || fail 'custom cache lacks the pin'
pass

scenario 'unreachable source reports exactly two lines'
ready
archive=$tmp/offline
mkdir -p "$archive/scripts" "$tmp/no-wait"
cp "$tool" "$archive/scripts/crystal-upstream.sh"
cp "$repo/crystal-upstream.lock" "$archive/crystal-upstream.lock"
cp "$repo/.gitignore" "$archive/.gitignore"
printf '#!/bin/sh\nexit 0\n' > "$tmp/no-wait/sleep"
chmod +x "$tmp/no-wait/sleep"
repo=$archive
count=$(awk '!/^#/ { n++ } END { print n+0 }' "$repo/crystal-upstream.lock")
(PATH="$tmp/no-wait:$PATH" IYI_CRYSTAL_UPSTREAM_SOURCE="file://$tmp/absent" IYI_CRYSTAL_UPSTREAM_CACHE="$tmp/empty-cache.git" expect_error ensure)
printf 'crystal-upstream: %s files under src/ and spec/ come from Crystal commit %s, and it could not be fetched.\n' "$count" "$pin" > "$tmp/expected"
printf '%s\n' '  Online, run the same command again. Offline, set IYI_CRYSTAL_UPSTREAM_SOURCE to a git repository that has that commit (a clone of iyilang/iyi or crystal-lang/crystal), or IYI_CRYSTAL_UPSTREAM_CACHE to a cache filled while online.' >> "$tmp/expected"
cmp -s "$tmp/expected" "$tmp/err" || fail 'offline message differs'
pass

scenario 'default URLs are retried in order'
ready
archive=$tmp/default-source
mkdir -p "$archive/scripts" "$tmp/fetch-bin"
cp "$tool" "$archive/scripts/crystal-upstream.sh"
cp "$repo/crystal-upstream.lock" "$archive/crystal-upstream.lock"
cp "$repo/.gitignore" "$archive/.gitignore"
cp "$tmp/no-wait/sleep" "$tmp/fetch-bin/sleep"
cat > "$tmp/fetch-bin/git" <<'FETCH'
#!/bin/sh
for arg do
  if [ "$arg" = fetch ]; then
    printf '%s\n' "$*" >> "$FETCH_LOG"
    exit 1
  fi
done
exec "$real_git" "$@"
FETCH
chmod +x "$tmp/fetch-bin/git"
FETCH_LOG=$tmp/fetch-log
export FETCH_LOG
repo=$archive
(PATH="$tmp/fetch-bin:$PATH" IYI_CRYSTAL_UPSTREAM_SOURCE= IYI_CRYSTAL_UPSTREAM_CACHE="$tmp/default-cache.git" expect_error ensure)
awk '
  NR <= 3 && index($0, "https://github.com/iyilang/iyi.git") == 0 { bad=1 }
  NR > 3 && index($0, "https://github.com/crystal-lang/crystal.git") == 0 { bad=1 }
  END { if (NR != 6 || bad) exit 1 }
' "$FETCH_LOG" || fail 'default fetches differ in number or order'
pass

scenario 'concurrent ensure runs both succeed'
ready
rm -rf "$repo/.build/crystal-upstream"
rm "$repo/src/a.cr" "$repo/src/b.cr" "$repo/src/link.cr"
run ensure > "$tmp/concurrent-a.out" 2> "$tmp/concurrent-a.err" & first=$!
run ensure > "$tmp/concurrent-b.out" 2> "$tmp/concurrent-b.err" & second=$!
status=0
wait "$first" || status=$?
wait "$second" || status=$?
[ "$status" -eq 0 ] || fail 'concurrent ensure failed'
[ "$(awk 'NR == 1 { print } END { if (NR != 1) print "extra" }' "$tmp/concurrent-a.out")" = ok ] || fail 'first ensure did not print ok'
[ "$(awk 'NR == 1 { print } END { if (NR != 1) print "extra" }' "$tmp/concurrent-b.out")" = ok ] || fail 'second ensure did not print ok'
[ ! -e "$repo/.build/crystal-upstream/mutex" ] || fail 'mutex was left behind'
pass

scenario 'occupied mutex times out without removing its owner'
ready
rm "$repo/.build/crystal-upstream/index"
mkdir "$repo/.build/crystal-upstream/mutex"
printf '%s\n' other > "$repo/.build/crystal-upstream/mutex/pid"
(PATH="$tmp/no-wait:$PATH" expect_error ensure)
grep -Fxq 'crystal-upstream: timed out waiting for the state lock' "$tmp/err" || fail 'missing timeout diagnostic'
[ "$(awk 'NR == 1 { print }' "$repo/.build/crystal-upstream/mutex/pid")" = other ] || fail 'removed another owner mutex'
rm -rf "$repo/.build/crystal-upstream/mutex"
pass

scenario 'check refuses missing and duplicate commit headers'
ready
copy_baseline
awk '!/^# commit / { print }' "$tmp/baseline-lock" > "$repo/crystal-upstream.lock"
check_problem 'lock must have exactly one commit line'
restore_baseline
awk '/^# commit / { print } { print }' "$tmp/baseline-lock" > "$repo/crystal-upstream.lock"
check_problem 'lock must have exactly one commit line'
restore_baseline
pass

scenario 'check refuses malformed entries'
awk 'BEGIN { added=0 } !/^#/ && !added { print "not an index line"; added=1 } { print }' "$tmp/baseline-lock" > "$repo/crystal-upstream.lock"
check_problem 'invalid lock entry: not an index line'
restore_baseline
pass

scenario 'check refuses a wrong blob or mode'
other_blob=$(git -C "$source_repo" rev-parse "$pin:src/b.cr")
awk -F '\t' -v blob="$other_blob" 'BEGIN { OFS="\t" } $2 == "src/a.cr" { $1="100644 blob " blob } { print }' "$tmp/baseline-lock" > "$repo/crystal-upstream.lock"
check_problem 'lock entry does not match the pin: src/a.cr'
restore_baseline
awk -F '\t' 'BEGIN { OFS="\t" } $2 == "src/a.cr" { sub(/^100644/, "100755", $1) } { print }' "$tmp/baseline-lock" > "$repo/crystal-upstream.lock"
check_problem 'lock entry does not match the pin: src/a.cr'
restore_baseline
pass

scenario 'check refuses unsorted paths'
awk '/^#/ { print; next } { entry[++n]=$0 } END { for (i=n; i>0; i--) print entry[i] }' "$tmp/baseline-lock" > "$repo/crystal-upstream.lock"
sync_block
check_problem 'lock paths are not sorted'
restore_baseline
pass

scenario 'check refuses duplicate paths'
awk '!/^#/ && !added { print; added=1 } { print }' "$tmp/baseline-lock" > "$repo/crystal-upstream.lock"
sync_block
check_problem 'duplicate lock path:'
restore_baseline
pass

scenario 'check refuses out-of-scope paths'
git -C "$repo" rm -q --cached -- src/compiler/own.cr
{ awk '/^#/ { print }' "$tmp/baseline-lock"; { awk '!/^#/ { print }' "$tmp/baseline-lock"; git -C "$source_repo" ls-tree "$pin" -- src/compiler/own.cr; } | LC_ALL=C sort -t "$(printf '\t')" -k2; } > "$repo/crystal-upstream.lock"
sync_block
check_problem 'out-of-scope lock path: src/compiler/own.cr'
restore_baseline
git -C "$repo" add src/compiler/own.cr
pass

scenario 'check refuses tracked lock paths'
printf '%s\n' 'tracked fork edit' > "$repo/src/a.cr"
git -C "$repo" add -f src/a.cr
check_problem 'lock path is tracked: src/a.cr'
git -C "$repo" rm -q --cached -- src/a.cr
expect_ok restore src/a.cr
restore_baseline
pass

scenario 'check refuses a mismatched ignore block'
awk '$0 != "/src/a.cr" { print }' "$tmp/baseline-ignore" > "$repo/.gitignore"
check_problem '.gitignore block does not match the lock'
restore_baseline
pass

scenario 'check refuses a tracked file identical to the pin'
git -C "$repo" checkout -q "$pin" -- src/dirty.cr
check_problem 'tracked file matches the pin, run take: src/dirty.cr'
printf '%s\n' 'local edit' > "$repo/src/dirty.cr"
git -C "$repo" add src/dirty.cr
expect_ok check
pass

scenario 'usage errors and missing lock are refused'
capture unknown
[ "$status" -eq 2 ] || fail 'unknown command did not exit 2'
capture ensure extra
[ "$status" -eq 2 ] || fail 'extra ensure argument did not exit 2'
capture adopt
[ "$status" -eq 2 ] || fail 'missing adopt argument did not exit 2'
capture take --all src/a.cr
[ "$status" -eq 2 ] || fail 'invalid take arguments did not exit 2'
rm "$repo/crystal-upstream.lock"
expect_error check
grep -Fq 'crystal-upstream.lock is missing' "$tmp/err" || fail 'missing-lock check diagnostic absent'
expect_error restore
grep -Fq 'crystal-upstream.lock is missing' "$tmp/err" || fail 'missing-lock restore diagnostic absent'
capture init invalid
[ "$status" -eq 2 ] || fail 'invalid pin did not exit 2'
pass
