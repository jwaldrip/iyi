#!/usr/bin/env bash
# Run every program under this directory on the hosted compiler and on the
# port, and compare both exits with expected.tsv. A row that no longer matches
# is printed as CHANGED and the script exits 1, so a closed gap shows by name.
#
#   make
#   bash repro/port-gaps/run.sh [name ...]
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
HOSTED="$REPO/bin/iyi"
PORT="$REPO/.build/iyi-stage1-tests"

[ -x "$HOSTED" ] || { echo "no $HOSTED: run make first" >&2; exit 2; }
if [ "$(uname -s)" = Darwin ] && command -v brew >/dev/null 2>&1; then
  LIBRARY_PATH="$(brew --prefix bdw-gc)/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
  export LIBRARY_PATH
fi
if [ ! -x "$PORT" ]; then
  echo "== building the port (stage one) with the hosted compiler"
  IYI_PATH="$REPO/src" "$HOSTED" build -o "$PORT" "$REPO/src/compiler/stage1.iyi" || exit 2
fi

WORK="$(mktemp -d)" || exit 2
trap 'rm -rf "$WORK"' EXIT

# The first line that says why, or the summary when there is none.
first() {
  awk '/Error:|panic:|killed by signal/ { print; found = 1; exit }
       /passed,/ { summary = $0 }
       END { if (!found) print summary }' "$1" | cut -c1-220
}

run() {
  ( cd "$HERE/$1" && env -u IYI_PATH -u CRYSTAL_PATH -u IYI_OPTS -u CRYSTAL_OPTS "$2" test "$3" ) > "$4" 2>&1
}

cases=0
changed=0
while IFS="$(printf '\t')" read -r name test want_hosted want_port shows; do
  case "$name" in ''|'#'*) continue ;; esac
  if [ "$#" -gt 0 ]; then
    wanted=0
    for pick in "$@"; do [ "$pick" = "$name" ] && wanted=1; done
    [ "$wanted" -eq 1 ] || continue
  fi
  cases=$((cases + 1))
  run "$name" "$HOSTED" "$test" "$WORK/hosted.out"; got_hosted=$?
  run "$name" "$PORT" "$test" "$WORK/port.out"; got_port=$?
  verdict='same   '
  if [ "$got_hosted" != "$want_hosted" ] || [ "$got_port" != "$want_port" ]; then
    verdict='CHANGED'
    changed=$((changed + 1))
  fi
  echo "$verdict $name: $shows"
  echo "    hosted exit $got_hosted (expected $want_hosted): $(first "$WORK/hosted.out")"
  echo "    port   exit $got_port (expected $want_port): $(first "$WORK/port.out")"
done < "$HERE/expected.tsv"

echo "$cases programs, $changed changed"
[ "$cases" -gt 0 ] && [ "$changed" -eq 0 ]
