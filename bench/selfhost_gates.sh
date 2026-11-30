#!/usr/bin/env bash
# Runs every self-host and native compiler component gate and prints one verdict
# line per gate. Several gates mutate sources and rebuild the compiler, so two
# gates never run in one checkout at a time. One after another in this checkout
# is the default. SELFHOST_LANES=N runs a run's gates N at a time: lane 1 in
# this checkout and every other lane in a checkout of its own, a git worktree
# of the same commit with this one's built compiler copied in, and with its
# own compiler cache, where the daemon's socket lives. The gates are dealt to
# the lanes as they are to the shards, heaviest first into the lightest lane.
# A gate uses one core: on a Mac selfhost_semantic_types_exercise took 271 s of
# wall time and 252 s of CPU, and selfhost_lower_closure_exercise 380 s and
# 402 s.
#
#   bash bench/selfhost_gates.sh               # every gate, in one run
#   bash bench/selfhost_gates.sh --shard 2/4   # the second of four shards
#   bash bench/selfhost_gates.sh --list        # the deal into eight shards; runs none
#   bash bench/selfhost_gates.sh --list 3      # the deal into three
#
# CI runs one job per shard on each host, so no job holds every gate. The deal is
# by weight, the way bench/std_siblings.sh deals its shards: every gate, heaviest
# first, goes to the shard with the least weight so far (the first such shard on a
# tie, and gates of one weight by name), so the same gates land together everywhere.
# The weights are in bench/selfhost_gates.weights, with where each number came from.
# A gate with no weight is dealt at DEFAULT_WEIGHT and printed as unweighted, so a
# run measures it. A weight for a gate that does not exist is ignored.
#
# Each gate's full output goes to a log under $SELFHOST_GATE_LOGS (default: a fresh
# temporary directory), is printed after the gate ends, and is retained by CI.
# Exit status is 0 only when every gate it runs exits 0, or fails on a host that
# bench/selfhost_gates.known lists it for (an exact list: a listed gate that passes
# fails the run until its row is removed).
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WEIGHTS="$REPO/bench/selfhost_gates.weights"
DEFAULT_SHARDS=8
DEFAULT_WEIGHT=300

mode=all
shard=0
shards=0
if [ "$#" -gt 0 ]; then
  case "$1" in
    --shard)
      if [ "$#" -ne 2 ]; then
        echo "bench/selfhost_gates.sh: --shard takes one K/N, such as --shard 2/4" >&2
        exit 2
      fi
      case "$2" in
        */*) shard="${2%%/*}"; shards="${2#*/}" ;;
        *) echo "bench/selfhost_gates.sh: --shard $2: want K/N, such as 2/4" >&2; exit 2 ;;
      esac
      case "$shard" in "" | *[!0-9]*) echo "bench/selfhost_gates.sh: --shard $2: K is not a number" >&2; exit 2 ;; esac
      case "$shards" in "" | *[!0-9]*) echo "bench/selfhost_gates.sh: --shard $2: N is not a number" >&2; exit 2 ;; esac
      if [ "$shards" -lt 1 ] || [ "$shard" -lt 1 ] || [ "$shard" -gt "$shards" ]; then
        echo "bench/selfhost_gates.sh: --shard $2: shard $shard is not in 1 to $shards" >&2
        exit 2
      fi
      mode=shard ;;
    --list)
      if [ "$#" -gt 2 ]; then
        echo "bench/selfhost_gates.sh: --list takes at most one number, the shard count N" >&2
        exit 2
      fi
      shards="${2:-$DEFAULT_SHARDS}"
      case "$shards" in "" | *[!0-9]*) echo "bench/selfhost_gates.sh: --list $shards: N is not a number" >&2; exit 2 ;; esac
      if [ "$shards" -lt 1 ]; then
        echo "bench/selfhost_gates.sh: --list $shards: N is at least 1" >&2
        exit 2
      fi
      mode=list ;;
    *)
      echo "bench/selfhost_gates.sh: unknown argument '$1' (usage: bash bench/selfhost_gates.sh [--shard K/N | --list [N]])" >&2
      exit 2 ;;
  esac
fi

LANES="${SELFHOST_LANES:-1}"
case "$LANES" in
  "" | *[!0-9]*) echo "bench/selfhost_gates.sh: SELFHOST_LANES=$LANES: want a whole number, 1 or more" >&2; exit 2 ;;
esac
LANES=$((10#$LANES))
if [ "$LANES" -lt 1 ]; then
  echo "bench/selfhost_gates.sh: SELFHOST_LANES=$LANES: want a whole number, 1 or more" >&2
  exit 2
fi

gates=()
for gate in "$REPO"/bench/selfhost_*_exercise.sh; do
  [ -f "$gate" ] && gates+=("$gate")
done
for gate in "$REPO"/bench/native_*_exercise.sh; do
  [ -f "$gate" ] && gates+=("$gate")
done
if [ "${#gates[@]}" -eq 0 ]; then
  echo "== 0. no compiler component gates found"
  echo "SOME SELFHOST GATES FAILED"
  exit 1
fi

# "NAME WEIGHT [unweighted]" for every gate, heaviest first, by name on a tie.
# Then "SHARD WEIGHT NAME [unweighted]", each gate to the lightest shard so far.
deal() {
  local table
  table="$(awk '$1 ~ /^(selfhost|native)_/ && $2 ~ /^[0-9]+$/ { printf "%s %s ", $1, $2 }' "$WEIGHTS")"
  for gate in "${gates[@]}"; do
    basename "$gate" .sh
  done | awk -v table="$table" -v dflt="$DEFAULT_WEIGHT" '
    BEGIN { n = split(table, t, " "); for (i = 1; i < n; i += 2) w[t[i]] = t[i + 1] }
    { if ($1 in w) print $1, w[$1]; else print $1, dflt, "unweighted" }' |
    LC_ALL=C sort -k2,2nr -k1,1 |
    awk -v n="$shards" '{
      k = 1
      for (i = 2; i <= n; i++) if (load[i] < load[k]) k = i
      load[k] += $2
      if ($3 != "") print k, $2, $1, $3; else print k, $2, $1 }'
}

dealt=""
if [ "$mode" != all ]; then
  [ -f "$WEIGHTS" ] || { echo "FAIL: the weights file $WEIGHTS is missing"; exit 1; }
  dealt="$(deal)"
  # A deal that does not hold every gate once is refused before anything runs: a
  # gate dropped from every shard would pass by never running.
  dealt_lines=$(printf '%s\n' "$dealt" | awk -v n="$shards" 'NF >= 3 && $1 >= 1 && $1 <= n' | wc -l | tr -d ' ')
  dealt_names=$(printf '%s\n' "$dealt" | awk 'NF >= 3 { print $3 }' | LC_ALL=C sort -u | wc -l | tr -d ' ')
  if [ "$dealt_lines" -ne "${#gates[@]}" ] || [ "$dealt_names" -ne "${#gates[@]}" ]; then
    echo "FAIL: the deal holds $dealt_lines lines and $dealt_names gates, not each of the ${#gates[@]} once"
    exit 1
  fi
fi

if [ "$mode" = list ]; then
  echo "# the self-host gates dealt into $shards shards by $(basename "$WEIGHTS") (SHARD WEIGHT NAME; seconds on Linux, GitHub's ubuntu-24.04)"
  printf '%s\n' "$dealt" | LC_ALL=C sort -s -k1,1n
  printf '%s\n' "$dealt" | awk -v n="$shards" '{ c[$1]++; s[$1] += $2 }
    END { for (k = 1; k <= n; k++) printf "# shard %d of %d: %d of %d gates, %d s by the weights\n", k, n, c[k], NR, s[k] }'
  exit 0
fi

LOGDIR="${SELFHOST_GATE_LOGS:-$(mktemp -d)}"
mkdir -p "$LOGDIR"
cd "$REPO"
. "$REPO/bench/lib/host.sh" || exit 1
require_test_host || exit 1
head="$(git rev-parse HEAD)" || exit 1
identity="$LOGDIR/run-${head}-${HOST_ID}-${GITHUB_RUN_ATTEMPT:-local}.txt"
{
  printf 'checked-out-head=%s\nhost=%s\n' "$head" "$HOST_ID"
  if [ -n "${SELFHOST_SOURCE_SHA:-}" ]; then
    printf 'source-head=%s\n' "$SELFHOST_SOURCE_SHA"
  fi
  printf 'run-id=%s\nrun-attempt=%s\n' "${GITHUB_RUN_ID:-local}" "${GITHUB_RUN_ATTEMPT:-local}"
} > "$identity" || exit 1
cat "$identity"
if [ "${GITHUB_ACTIONS:-}" = true ] && [ "$head" != "${GITHUB_SHA:-}" ]; then
  echo "checked-out HEAD differs from the workflow revision" >&2
  exit 1
fi


total=${#gates[@]}
mine=""
if [ "$mode" = shard ]; then
  mine=" $(printf '%s\n' "$dealt" | awk -v k="$shard" '$1 == k { printf "%s ", $3 }')"
  size=$(printf '%s\n' "$dealt" | awk -v k="$shard" '$1 == k' | wc -l | tr -d ' ')
  echo "== 1. Running shard $shard of $shards: $size of $total selfhost gates in order (logs: $LOGDIR)"
  for gate in "${gates[@]}"; do
    name="$(basename "$gate" .sh)"
    case "$mine" in *" $name "*) echo "gate: $name.sh" ;; esac
  done
  unweighted="$(printf '%s\n' "$dealt" | awk -v k="$shard" '$1 == k && $4 == "unweighted" { printf "%s ", $3 }')"
  [ -n "$unweighted" ] && echo "unweighted (dealt at $DEFAULT_WEIGHT s until a run measures them): $unweighted"
else
  echo "== 1. Running ${#gates[@]} selfhost gates in order (logs: $LOGDIR)"
  printf 'gate: %s\n' "${gates[@]##*/}"
fi

# Gates known to fail on a host: "<host> <gate> <the gap>" rows, an exact list. A listed gate that fails on its host is
# reported with its gap and does not fail the run; a listed gate that exits 0 does (remove its row then).
KNOWN="$REPO/bench/selfhost_gates.known"
known_gap() { # known_gap <gate> -> prints the gap listed for this host, or nothing
  [ -f "$KNOWN" ] || return 0
  awk -v host="$HOST_ID" -v gate="$1" '$0 !~ /^#/ && $1 == host && $2 == gate { $1 = ""; $2 = ""; sub(/^  /, ""); print; exit }' "$KNOWN"
}

status=0
failed=()
known=()
ran=0
if [ -f "$KNOWN" ]; then
  for name in $(awk -v host="$HOST_ID" '$0 !~ /^#/ && $1 == host { print $2 }' "$KNOWN"); do
    if [ ! -f "$REPO/bench/$name.sh" ]; then
      echo "STALE ROW: bench/selfhost_gates.known lists $name for $HOST_ID, and there is no bench/$name.sh"
      status=1
    fi
  done
fi

# The gates this run holds, in the order it runs them one at a time.
names=()
for gate in "${gates[@]}"; do
  name="$(basename "$gate" .sh)"
  if [ "$mode" = shard ]; then
    case "$mine" in *" $name "*) ;; *) continue ;; esac
  fi
  names+=("$name")
done
ran=${#names[@]}
[ "$LANES" -gt "$ran" ] && [ "$ran" -gt 0 ] && LANES=$ran

STATE="$(mktemp -d)"
: > "$STATE/verdicts"

# run_gate <checkout> <gate>: one gate in the checkout it is given. Its verdict
# line and its log are printed when it ends, and "<gate> <exit status>" is
# recorded. With lanes, mkdir is the lock that keeps one gate's lines together.
run_gate() {
  local tree="$1" name="$2" log rc started elapsed limited
  log="$LOGDIR/$name.log"
  started=$SECONDS
  bash "$tree/bench/$name.sh" > "$log" 2>&1
  rc=$?
  elapsed=$((SECONDS - started))
  limited="$(grep -c '^host-limited:' "$log" || true)"
  if [ "$LANES" -gt 1 ]; then
    until mkdir "$STATE/printing" 2>/dev/null; do sleep 1; done
  fi
  printf '%-44s exit=%s host-limited=%s seconds=%s\n' "$name" "$rc" "$limited" "$elapsed"
  [ -n "${CI:-}" ] && printf '::group::%s (%s)\n' "$name" "$HOST_ID"
  cat "$log"
  [ -n "${CI:-}" ] && echo '::endgroup::'
  if [ -n "$(known_gap "$name")" ] && [ "$rc" -eq 0 ]; then
    echo "REMOVE THE ROW: $name is listed for $HOST_ID in bench/selfhost_gates.known and now exits 0"
  fi
  printf '%s %s\n' "$name" "$rc" >> "$STATE/verdicts"
  [ "$LANES" -gt 1 ] && rmdir "$STATE/printing"
  return 0
}

if [ "$ran" -gt 0 ] && [ "$LANES" -eq 1 ]; then
  for name in "${names[@]}"; do
    run_gate "$REPO" "$name"
  done
elif [ "$ran" -gt 0 ]; then
  [ -f "$WEIGHTS" ] || { echo "FAIL: the weights file $WEIGHTS is missing"; exit 1; }
  weighted="$dealt"
  [ "$mode" = all ] && weighted="$(shards=1; deal)"
  lanes_dealt="$(printf '%s\n' "$weighted" | awk -v k="$shard" -v mode="$mode" -v n="$LANES" '
    NF >= 3 && (mode == "all" || $1 == k) {
      lane = 1
      for (i = 2; i <= n; i++) if (load[i] < load[lane]) lane = i
      load[lane] += $2
      print lane, $3
    }')"
  # The other lanes are git worktrees of this commit, so this checkout must be
  # at its commit: a change that is not committed would run in lane 1 alone.
  # git checks the tree out the way it did here. Copying it file by file fails
  # on Windows, where a symlink cannot be made before the file it names.
  if ! git -C "$REPO" diff --quiet HEAD --; then
    echo "FAIL: lanes: this checkout differs from its commit, and the other lanes are checked out from the commit."
    echo "  Commit the change, or run with SELFHOST_LANES=1."
    exit 1
  fi
  # They go under $SELFHOST_LANE_ROOT (default: the temporary directory), named
  # by the path with every symlink resolved. A gate compares what the compiler
  # prints for a file against the path it expects, and the compiler resolves
  # symlinks: under darwin's /var/folders, which is a symlink into /private,
  # selfhost_command_exercise failed in a second checkout on that difference.
  lane_parent="${SELFHOST_LANE_ROOT:-${TMPDIR:-/tmp}}"
  mkdir -p "$lane_parent" || { echo "FAIL: lanes: $lane_parent could not be made"; exit 1; }
  LANE_ROOT="$(mktemp -d "${lane_parent%/}/selfhost-lanes.XXXXXX")" || { echo "FAIL: lanes: no directory under $lane_parent"; exit 1; }
  LANE_ROOT="$(cd "$LANE_ROOT" && pwd -P)"
  echo "lanes: $LANES gates at a time, lane 1 in this checkout and the others in worktrees of its commit under $LANE_ROOT"
  k=2
  while [ "$k" -le "$LANES" ]; do
    mkdir "$LANE_ROOT/$k" && git -C "$REPO" worktree add --quiet --detach "$LANE_ROOT/$k/repo" HEAD || {
      echo "FAIL: lane $k: no worktree of this commit could be made at $LANE_ROOT/$k/repo"
      exit 1
    }
    if [ -d "$REPO/.build" ]; then
      cp -Rp "$REPO/.build" "$LANE_ROOT/$k/repo/.build" || {
        echo "FAIL: lane $k: the built compiler could not be copied to $LANE_ROOT/$k/repo/.build"
        exit 1
      }
    fi
    k=$((k + 1))
  done
  k=1
  while [ "$k" -le "$LANES" ]; do
    echo "lane $k: $(printf '%s\n' "$lanes_dealt" | awk -v k="$k" '$1 == k { printf "%s ", $2 }')"
    k=$((k + 1))
  done
  lane_pids=""
  k=1
  while [ "$k" -le "$LANES" ]; do
    lane_names="$(printf '%s\n' "$lanes_dealt" | awk -v k="$k" '$1 == k { printf "%s ", $2 }')"
    if [ "$k" -eq 1 ]; then tree="$REPO"; else tree="$LANE_ROOT/$k/repo"; fi
    (
      cd "$tree" || exit 1
      if [ "$k" -gt 1 ]; then
        IYI_CACHE_DIR="$(native_path "$LANE_ROOT/$k/cache")"
        export IYI_CACHE_DIR
      fi
      for name in $lane_names; do
        run_gate "$tree" "$name"
      done
    ) &
    lane_pids="$lane_pids $!"
    k=$((k + 1))
  done
  for pid in $lane_pids; do
    wait "$pid"
  done
  k=2
  while [ "$k" -le "$LANES" ]; do
    git -C "$REPO" worktree remove --force "$LANE_ROOT/$k/repo" > /dev/null 2>&1
    k=$((k + 1))
  done
  git -C "$REPO" worktree prune > /dev/null 2>&1
  rm -rf "$LANE_ROOT" 2>/dev/null || true
fi

# A gate with no recorded verdict did not run: its lane ended before it.
if [ "$ran" -gt 0 ]; then
  for name in "${names[@]}"; do
    rc="$(awk -v g="$name" '$1 == g { print $2; exit }' "$STATE/verdicts")"
    gap="$(known_gap "$name")"
    if [ -z "$rc" ]; then
      status=1
      failed+=("$name (no verdict: its lane ended before it ran)")
    elif [ -n "$gap" ] && [ "$rc" -ne 0 ]; then
      known+=("$name: $gap")
    elif [ -n "$gap" ]; then
      status=1
      failed+=("$name (listed as known, now passes)")
    elif [ "$rc" -ne 0 ]; then
      status=1
      failed+=("$name")
    fi
  done
fi
rm -rf "$STATE"

if [ "$mode" = shard ] && [ "$ran" -eq 0 ]; then
  if [ "$total" -ge "$shards" ]; then
    echo "FAIL: shard $shard of $shards ran no gate of the $total"
    status=1
  else
    echo "  (none in this shard)"
  fi
fi

echo
echo "== 2. Verdicts"
passed_count=$(( ran - ${#failed[@]} - ${#known[@]} ))
echo "  $passed_count/$ran gates passed"
if [ "${#known[@]}" -gt 0 ]; then
  for line in "${known[@]}"; do
    echo "  known on $HOST_ID (bench/selfhost_gates.known): $line"
  done
fi
if [ "${#failed[@]}" -gt 0 ]; then
  for name in "${failed[@]}"; do
    echo "  failed: $name"
  done
fi

echo
suffix=""
[ "$mode" = shard ] && suffix=" (shard $shard of $shards)"
if [ "$status" -eq 0 ]; then
  echo "== ALL SELFHOST GATES PASSED$suffix"
else
  echo "== SOME SELFHOST GATES FAILED$suffix"
fi
exit "$status"
