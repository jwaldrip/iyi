#!/usr/bin/env bash
# Builds each arm's compiler and, with it, kilim's bench/core.iyi --release,
# patched to run one case a fixed number of times (CASE, ITERS).
set -euo pipefail
mkdir -p out src rel dl
release() { # TAG -> the path of that release's iyi
  if [ ! -d rel/$1 ]; then
    asset=iyi-${1#v}-linux-x86_64.tar.gz
    mkdir -p dl/$1 rel/$1
    gh release download $1 -R iyilang/iyi -p "$asset" -p SHA256SUMS -D dl/$1
    (cd dl/$1 && sha256sum -c --ignore-missing SHA256SUMS) >&2
    tar -xzf dl/$1/$asset -C rel/$1
  fi
  find "$PWD/rel/$1" -type f -path "*/bin/iyi"
}
git init -q kilim
git -C kilim fetch -q --depth 1 https://github.com/tuntii/kilim c9ed521d44644c34280ddc95dfa71ef104146d08
git -C kilim checkout -q FETCH_HEAD
python3 - <<'PY'
p = "kilim/bench/timing.iyi"
s = open(p).read()
old = "-> Nil) : Nil\n  2.times { work.call }\n"
new = """-> Nil) : Nil
  if only = ENV["CASE"]?
    return if only != "#{name}|#{rows}"
    2.times { work.call }
    n = (ENV["ITERS"]? || "0").to_i
    t0 = Time.monotonic
    n.times { work.call }
    puts "ITERS #{n} ms #{(Time.monotonic - t0).total_milliseconds}"
    return
  end
  2.times { work.call }
"""
assert old in s
open(p, "w").write(s.replace(old, new))
p = "kilim/bench/core.iyi"
s = open(p).read()
assert "[100, 1000, 10000].each do |n|" in s
open(p, "w").write(s.replace("[100, 1000, 10000].each do |n|", "[100].each do |n|"))
PY
# Callgrind cannot follow the startup's clearing of 64 KiB under the stack
# pointer (it faults there); this build skips it. Startup only, subtracted out.
nozero() { # PRELUDE
  if grep -q 'low = high - 65536_u64' "$1"; then
    sed -i 's/low = high - 65536_u64/low = high/' "$1"
    echo "nozero: $1"
  fi
}
seed=$(release v0.23.0-rc1)
: > out/arms
while read -r name ref rest; do
  case $name in ''|'#'*) continue ;; esac
  case $ref in
    release:*)
      iyi=$(release ${ref#release:})
      for p in $(find rel/${ref#release:} -name prelude.iyi); do nozero $p; done
      ;;
    *)
      [ "$ref" != HEAD ] || ref=$GITHUB_SHA
      git init -q src/$name
      git -C src/$name fetch -q https://github.com/$GITHUB_REPOSITORY "$ref" ||
        git -C src/$name fetch -q https://github.com/iyilang/iyi "$ref"
      git -C src/$name checkout -q FETCH_HEAD
      nozero src/$name/src/iyi/prelude.iyi
      (cd src/$name && make seed="$seed" < /dev/null)
      iyi=$PWD/src/$name/.build/iyi
      ;;
  esac
  (cd kilim && IYI_CACHE_DIR=$(mktemp -d) "$iyi" build --release -o "$OLDPWD/out/core-$name" bench/core.iyi)
  echo "$name" >> out/arms
done < probe/.github/perf-hover/arms.txt
ls -l out
