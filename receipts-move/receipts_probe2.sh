#!/usr/bin/env bash
# receipts_probe2.sh <iyi binary>
#
# Follows receipts_probe.sh. PWD is unset in every run, and each sequence has
# one TMPDIR and one cache, so what a copy misses on is the tie being probed.
#
#   s5  the run's directory is under no root (the test is in a subdirectory):
#       what a copy of the parent misses on
#   s6  which source positions tie a test to its directory: a panic raised
#       inside the library, `raise`, `assert`, an explicit `__FILE__`
#   s7  the element rows of the `raise` test in the directory and in its copy
set -u
IYI="$1"
unset IYI_PATH CRYSTAL_PATH IYI_CONFIG_PATH IYI_OPTS IYI_COMPILER LC_ALL CI

E="$(mktemp -d /tmp/receipts-probe2.XXXXXX)"
E="$(cd "$E" && pwd -P)"
mkdir -p "$E/p1/sub" "$E/c" "$E/tmp1"
python3 - "$E" <<'PY'
import pathlib, sys
e = pathlib.Path(sys.argv[1])
(e / "p1/sub/plain_test.iyi").write_text('x = 1 + 1\nexit(x == 2 ? 0 : 1)\n')
c = e / "c"
# Reaches a panic site inside the library only (an index out of bounds).
(c / "libraise_test.iyi").write_text('xs = [1, 2]\nexit(xs[1] == 2 ? 0 : 1)\n')
(c / "raise_test.iyi").write_text('raise "never" unless 1 + 1 == 2\n')
(c / "assert_test.iyi").write_text('assert 1 + 1 == 2\n')
(c / "file_test.iyi").write_text('exit(__FILE__.ends_with?("file_test.iyi") ? 0 : 1)\n')
PY

report() { # report <label> <json file> <exit status>
  python3 - "$1" "$2" "$3" <<'PY'
import json, os, sys
label, path, status = sys.argv[1:4]
text = open(path, encoding="utf-8", errors="replace").read()
doc = None
for start in (0, text.find("{")):
    if start < 0:
        continue
    try:
        doc = json.loads(text[start:])
        break
    except ValueError:
        pass
if doc is None:
    print(f"{label}: exit {status}, no JSON on stdout: {text[:300]!r}")
    sys.exit(0)
print(f"{label}: exit {status}, cached {doc.get('cached')}, failed {doc.get('failed')}")
for test in doc.get("tests", []):
    keep = {k: test[k] for k in ("reuse", "reason", "check", "check_reason") if test.get(k) not in (None, "")}
    print("    %-19s cached=%-5s status=%-5s profile=%s build=%s %s" % (
        os.path.basename(test.get("file", "?")), test.get("cached"), test.get("status"),
        str(test.get("profile"))[:10], str(test.get("portable_build"))[:10], json.dumps(keep, sort_keys=True)))
PY
}

run() { # run <label> <dir> <cache> <iyi test arguments...>
  local label="$1" dir="$2" cache="$3"
  shift 3
  local out="$E/out-$label.json" err="$E/err-$label.txt" status=0
  (cd "$dir" && env -u PWD -u OLDPWD TMPDIR="$E/tmp1" IYI_CACHE_DIR="$cache" "$IYI" test --json "$@" > "$out" 2> "$err") || status=$?
  report "$label" "$out" "$status"
  if [ -s "$err" ]; then awk 'NR<=5 { print "    stderr: " substr($0, 1, 220) }' "$err"; fi
}

echo "compiler: $IYI"
"$IYI" --version 2>&1 | awk 'NR<=1 { print "  " $0 }'
echo "work: $E"

echo "== s5: run from the parent of the test's directory, then from a copy of the parent"
run s5-p1-record "$E/p1" "$E/cache5" --cached sub
run s5-p1-again  "$E/p1" "$E/cache5" --cached sub
cp -R "$E/p1" "$E/p2"
run s5-p2-copy   "$E/p2" "$E/cache5" --cached sub

echo "== s6: which source positions tie a test to its directory"
run s6-c-record "$E/c" "$E/cache6" --cached .
run s6-c-again  "$E/c" "$E/cache6" --cached .
cp -R "$E/c" "$E/d"
run s6-d-copy   "$E/d" "$E/cache6" --cached .

echo "== s7: element rows of raise_test.iyi, in c and in its copy d"
for where in c d; do
  (cd "$E/$where" && env -u PWD -u OLDPWD TMPDIR="$E/tmp1" IYI_CACHE_DIR="$E/cache7" "$IYI" build -Diyi_observe \
     --stale-dump-elements "$E/elements-$where.jsonl" -o "$E/bin-$where" raise_test.iyi > "$E/build-$where.out" 2>&1) \
    || echo "  build in $where exited $?: $(awk 'NR<=3' "$E/build-$where.out")"
done
python3 - "$E" <<'PY'
import json, pathlib, sys
e = pathlib.Path(sys.argv[1])
def rows(name):
    path = e / f"elements-{name}.jsonl"
    if not path.is_file():
        return None
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
c, d = rows("c"), rows("d")
if c is None or d is None:
    print("  no element dump written")
    sys.exit(0)
print(f"  rows: {len(c)} in c, {len(d)} in d; a row's fields: {sorted(c[0]) if c else []}")
def text(row):
    return json.dumps(row, sort_keys=True)
only_c = [row for row in c if text(row) not in {text(other) for other in d}]
only_d = [row for row in d if text(row) not in {text(other) for other in c}]
print(f"  rows that are not the same in both: {len(only_c)} in c, {len(only_d)} in d")
for label, picked in (("c", only_c), ("d", only_d)):
    for row in picked[:6]:
        print(f"    {label}: " + text(row)[:420])
PY
echo "done: $E"
