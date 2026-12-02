#!/usr/bin/env bash
# receipts_probe3.sh <checkout with a built .build/iyi>
#
# The toolchain moves and nothing else does: one compiler binary and its
# library (`src/`) cloned to two paths, one test directory, one cache, one
# TMPDIR, PWD unset. That is what the three runners on one Mac do to a receipt
# once the test's own directory is out of the way, since `.build/iyi` finds its
# library beside itself.
#
#   s8  which tests miss, and on what, when only the toolchain's path differs
#   s9  how many element rows differ for the smallest test, and what the
#       differing elements' sources hold (a `raise` or an assertion, a cast,
#       a location macro)
set -u
FROM="$1"
unset IYI_PATH CRYSTAL_PATH IYI_CONFIG_PATH IYI_OPTS IYI_COMPILER LC_ALL CI

E="$(mktemp -d /tmp/receipts-probe3.XXXXXX)"
E="$(cd "$E" && pwd -P)"
mkdir -p "$E/t" "$E/tmp1" "$E/tc1/.build" "$E/tc2/.build"
for tc in tc1 tc2; do
  /bin/cp -c "$FROM/.build/iyi" "$E/$tc/.build/iyi" 2>/dev/null || /bin/cp "$FROM/.build/iyi" "$E/$tc/.build/iyi"
  /bin/cp -cR "$FROM/src" "$E/$tc/src" 2>/dev/null || /bin/cp -R "$FROM/src" "$E/$tc/src"
done
python3 - "$E/t" <<'PY'
import pathlib, sys
t = pathlib.Path(sys.argv[1])
(t / "plain_test.iyi").write_text('x = 1 + 1\nexit(x == 2 ? 0 : 1)\n')
(t / "libraise_test.iyi").write_text('xs = [1, 2]\nexit(xs[1] == 2 ? 0 : 1)\n')
(t / "raise_test.iyi").write_text('raise "never" unless 1 + 1 == 2\n')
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
        str(test.get("profile"))[:10], str(test.get("portable_build"))[:10], json.dumps(keep, sort_keys=True)[:260]))
PY
}

run() { # run <label> <toolchain> <iyi test arguments...>
  local label="$1" tc="$2"
  shift 2
  local out="$E/out-$label.json" err="$E/err-$label.txt" status=0
  (cd "$E/t" && env -u PWD -u OLDPWD TMPDIR="$E/tmp1" IYI_CACHE_DIR="$E/cache8" "$E/$tc/.build/iyi" test --json "$@" > "$out" 2> "$err") || status=$?
  report "$label" "$out" "$status"
  if [ -s "$err" ]; then awk 'NR<=5 { print "    stderr: " substr($0, 1, 220) }' "$err"; fi
}

echo "from: $FROM"
"$E/tc1/.build/iyi" --version 2>&1 | awk 'NR<=1 { print "  " $0 }'
echo "  the two binaries are the same bytes: $(cmp -s "$E/tc1/.build/iyi" "$E/tc2/.build/iyi" && echo yes || echo NO)"
echo "work: $E"

echo "== s8: one test directory, one cache, one TMPDIR; the toolchain at tc1, then at tc2"
run s8-tc1-record tc1 --cached .
run s8-tc1-again  tc1 --cached .
run s8-tc2-moved  tc2 --cached .

echo "== s9: element rows of plain_test.iyi under tc1 and under tc2"
for tc in tc1 tc2; do
  (cd "$E/t" && env -u PWD -u OLDPWD TMPDIR="$E/tmp1" IYI_CACHE_DIR="$E/cache9" "$E/$tc/.build/iyi" build -Diyi_observe \
     --stale-dump-elements "$E/elements-$tc.jsonl" -o "$E/bin-$tc" plain_test.iyi > "$E/build-$tc.out" 2>&1) \
    || echo "  build under $tc exited $?: $(awk 'NR<=3' "$E/build-$tc.out")"
done
python3 - "$E" <<'PY'
import collections, json, pathlib, re, sys
e = pathlib.Path(sys.argv[1])
def rows(name):
    path = e / f"elements-{name}.jsonl"
    if not path.is_file():
        return None
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
one, two = rows("tc1"), rows("tc2")
if one is None or two is None:
    print("  no element dump written")
    sys.exit(0)
def ident(row):
    return (row.get("kind"), row.get("key"), row.get("mapped"), row.get("line"))
by_two = collections.defaultdict(list)
for row in two:
    by_two[ident(row)].append(row)
differing, unmatched = [], 0
for row in one:
    others = by_two.get(ident(row))
    if not others:
        unmatched += 1
        continue
    if all(other.get("digest") != row.get("digest") for other in others):
        differing.append(row)
print(f"  rows: {len(one)} under tc1, {len(two)} under tc2; with no row of the same kind, key, mapped file and line under tc2: {unmatched}")
print(f"  rows whose digest differs: {len(differing)} of {len(one)}")
print("  by kind: " + ", ".join(f"{count} {kind}" for kind, count in collections.Counter(row.get('kind') for row in differing).most_common()))
RAISE = re.compile(r"\braise\b|\bassert\w*\b|\b__iyi_assert_fail\b")
CAST = re.compile(r"\.as\??\(")
MAGIC = re.compile(r"__FILE__|__DIR__")
texts = {}
def source(row):
    path = row.get("file") or ""
    if path not in texts:
        try:
            texts[path] = pathlib.Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            texts[path] = None
    lines = texts[path]
    first, last = row.get("line") or 0, row.get("end_line") or 0
    if lines is None or first < 1 or last < first:
        return None
    return "\n".join(lines[first - 1:last])
holds = collections.Counter()
unread = 0
examples = collections.defaultdict(list)
for row in differing:
    text = source(row)
    if text is None:
        unread += 1
        continue
    marks = tuple(name for name, pattern in (("a raise or an assertion", RAISE), ("a cast", CAST), ("a location macro", MAGIC)) if pattern.search(text))
    label = " + ".join(marks) if marks else "none of the three"
    holds[label] += 1
    if len(examples[label]) < 3:
        examples[label].append(f"{row.get('mapped')}:{row.get('line')} {str(row.get('key'))[:60]}")
print(f"  what the differing elements' sources hold (rows whose lines could not be read: {unread}):")
for label, count in holds.most_common():
    print(f"    {count:5d}  {label}   e.g. " + "; ".join(examples[label]))
same = [row for row in one if row not in differing]
print(f"  rows whose digest is the same: {len(same) - unmatched}")
PY
echo "done: $E"
