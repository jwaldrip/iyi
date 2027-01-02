#!/usr/bin/env bash
# Builds each arm's compiler and, with it, kilim's bench/core.iyi --release.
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
# One case at a time, named by CASE="name|rows", for a budget long enough to
# sample; CASE=none runs the setup alone, to be subtracted.
python3 - <<'EOF'
p = "kilim/bench/timing.iyi"
s = open(p).read()
s = s.replace("-> Nil) : Nil\n  2.times { work.call }\n", "-> Nil) : Nil\n  only = ENV[\"CASE\"]?\n  return if only && only != \"#{name}|#{rows}\"\n  budget = only ? 6000.0 : budget_ms\n  most = only ? 100000000 : 200\n  2.times { work.call }\n")
s = s.replace("spent < budget_ms && samples.size < 200", "spent < budget && samples.size < most")
# The collections the samples ran and what the heap stood at, for the bytes a run allocates.
s = s.replace("  samples = [] of Float64\n  spent = 0.0\n", "  colls = IyiMark.collections\n  held = IyiHeap.allocated_bytes\n  samples = [] of Float64\n  spent = 0.0\n")
s = s.replace("  samples.sort_in_place\n", "  puts \"ALLOC colls=#{IyiMark.collections - colls} budget=#{IyiHeap.budget} from=#{held} to=#{IyiHeap.allocated_bytes} runs=#{samples.size}\" if only\n  samples.sort_in_place\n")
assert "most = only" in s and "samples.size < most" in s and "ALLOC" in s
open(p, "w").write(s)
EOF
seed=$(release v0.23.0-rc1)
: > out/arms
while read -r name ref rest; do
  case $name in ''|'#'*) continue ;; esac
  case $ref in
    release:*) iyi=$(release ${ref#release:}) ;;
    *)
      [ "$ref" != HEAD ] || ref=$GITHUB_SHA
      git init -q src/$name
      git -C src/$name fetch -q https://github.com/$GITHUB_REPOSITORY "$ref" ||
        git -C src/$name fetch -q https://github.com/iyilang/iyi "$ref"
      git -C src/$name checkout -q FETCH_HEAD
      (cd src/$name && make seed="$seed" < /dev/null)
      iyi=$PWD/src/$name/.build/iyi
      ;;
  esac
  (cd kilim && IYI_CACHE_DIR=$(mktemp -d) "$iyi" build --release -o "$OLDPWD/out/core-$name" bench/core.iyi)
  echo "$name" >> out/arms
done < probe/.github/perf-kilim/arms.txt
ls -l out
