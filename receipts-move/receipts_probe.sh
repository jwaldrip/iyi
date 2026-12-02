#!/usr/bin/env bash
# receipts_probe.sh <iyi binary>
#
# What ties a stale receipt (`iyi test --cached`) to the place it was recorded,
# shown by runs rather than read from the code. Three tiny tests are recorded
# in a directory, the directory is copied, and the copy is run against the
# same cache. Nothing outside a new directory under /tmp is written.
#
#   s1  PWD unset in both runs, same TMPDIR, same cache: which tests hit in the copy
#   s2  PWD set (the usual case): what the copy misses on
#   s3  same directory, another TMPDIR: what it misses on
#   s4  same directory, the cache copied to another path: what it misses on
set -u
IYI="$1"
unset IYI_PATH CRYSTAL_PATH IYI_CONFIG_PATH IYI_OPTS IYI_COMPILER LC_ALL CI

E="$(mktemp -d /tmp/receipts-probe.XXXXXX)"
E="$(cd "$E" && pwd -P)"
mkdir -p "$E/a" "$E/tmp1" "$E/tmp2"
python3 - "$E/a" <<'PY'
import pathlib, sys
a = pathlib.Path(sys.argv[1])
# Reads its working directory as a string: passes in a directory named `a` only.
(a / "cwdread_test.iyi").write_text('cwd = Program.cwd || ""\nexit(cwd.ends_with?("/a") ? 0 : 1)\n')
# Reads nothing about where it is, and names no source position.
(a / "plain_test.iyi").write_text('x = 1 + 1\nexit(x == 2 ? 0 : 1)\n')
# Leaves `raise` its `file = __FILE__` default.
(a / "raise_test.iyi").write_text('raise "never" unless 1 + 1 == 2\n')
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
    print("    %-17s cached=%-5s status=%-5s profile=%s build=%s %s" % (
        os.path.basename(test.get("file", "?")), test.get("cached"), test.get("status"),
        str(test.get("profile"))[:10], str(test.get("portable_build"))[:10], json.dumps(keep, sort_keys=True)))
PY
}

run() { # run <label> <dir> <cache> <tmpdir> <set|unset: PWD> <iyi test arguments...>
  local label="$1" dir="$2" cache="$3" tmp="$4" pwdmode="$5"
  shift 5
  local out="$E/out-$label.json" err="$E/err-$label.txt" status=0
  if [ "$pwdmode" = unset ]; then
    (cd "$dir" && env -u PWD -u OLDPWD TMPDIR="$tmp" IYI_CACHE_DIR="$cache" "$IYI" test --json "$@" > "$out" 2> "$err") || status=$?
  else
    (cd "$dir" && env -u OLDPWD TMPDIR="$tmp" IYI_CACHE_DIR="$cache" "$IYI" test --json "$@" > "$out" 2> "$err") || status=$?
  fi
  report "$label" "$out" "$status"
  if [ -s "$err" ]; then awk 'NR<=5 { print "    stderr: " substr($0, 1, 220) }' "$err"; fi
}

echo "compiler: $IYI"
"$IYI" --version 2>&1 | awk 'NR<=2 { print "  " $0 }'
echo "work: $E"

echo "== s1: PWD unset in both runs, one TMPDIR, one cache"
run s1-a-record "$E/a" "$E/cache1" "$E/tmp1" unset --cached .
run s1-a-again  "$E/a" "$E/cache1" "$E/tmp1" unset --cached .
cp -R "$E/a" "$E/b"
run s1-b-copy   "$E/b" "$E/cache1" "$E/tmp1" unset --cached .
echo "   the copy's own verdict, run without receipts in a cache of its own:"
run s1-b-plain  "$E/b" "$E/cache-plain" "$E/tmp1" unset .

echo "== s2: PWD set, one TMPDIR, one cache"
run s2-a-record "$E/a" "$E/cache2" "$E/tmp1" set --cached .
run s2-a-again  "$E/a" "$E/cache2" "$E/tmp1" set --cached .
run s2-b-copy   "$E/b" "$E/cache2" "$E/tmp1" set --cached .

echo "== s3: one directory, PWD set, TMPDIR moves"
run s3-a-record "$E/a" "$E/cache3" "$E/tmp1" set --cached .
run s3-a-again  "$E/a" "$E/cache3" "$E/tmp1" set --cached .
cp -R "$E/cache3" "$E/cache4"
run s3-a-tmp2   "$E/a" "$E/cache3" "$E/tmp2" set --cached .

echo "== s4: one directory, PWD set, one TMPDIR, the cache copied to another path"
run s4-a-cache4 "$E/a" "$E/cache4" "$E/tmp1" set --cached .
echo "done: $E"
