#!/usr/bin/env bash
# The perf samples of each row's timed part only, by symbol and thread. Arms
# alternate within a row so a slow stretch of the runner hits all of them.
set -uo pipefail

arms=$(awk '!/^#/ && NF {print $1}' probe/.github/x86-perf/arms.txt)
mkdir -p out/window out/times
{ uname -a; lscpu; } > out/cpu.txt

# row:marker (a symbol only the timed part runs)
for pair in "JsonGenerate:Std::Json::Builder" "Pidigits:BigInt" "Binarytrees:TreeNode"; do
  row=${pair%%:*}
  marker=${pair#*:}
  for round in 1 2 3; do
    for arm in $arms; do
      data=/tmp/$row.$arm.$round.data
      perf record -q -e cpu-clock -F 20000 -o $data -- bash -c "for i in 1 2 3; do out/bin/$arm $row >> out/times/$row.$arm; done" >/dev/null 2>&1
      perf script -i $data -F pid,tid,time,ip,sym,dso 2>/dev/null >> /tmp/$row.$arm.script
      rm -f $data
    done
  done
  for arm in $arms; do
    python3 probe/.github/x86-perf/window.py "$marker" 20000 < /tmp/$row.$arm.script > out/window/$row.$arm.txt
    echo "== $row $arm"; head -30 out/window/$row.$arm.txt
  done
done
