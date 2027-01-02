#!/usr/bin/env bash
# Collector counts and wall time of mbt (metric's Binarytrees with counters),
# the metric row's own time, and on Linux the samples of its timed part.
set -uo pipefail

arms=$(awk '!/^#/ && NF {print $1}' probe/.github/x86-treesgc/arms.txt)
exe=
[ "$RUNNER_OS" = Windows ] && exe=.exe
mkdir -p out/times out/window

if [ "$RUNNER_OS" = Linux ]; then lscpu > out/cpu.txt; nproc; fi

for round in 1 2 3 4 5 6 7 8 9; do
  for arm in $arms; do
    if [ "$RUNNER_OS" = Linux ]; then
      /usr/bin/time -f "maxrss_kb=%M cpu_s=%U+%S wall=%e" -o /tmp/t out/bin/mbt-$arm > /tmp/o
      echo "$arm $(tr '\n' ' ' < /tmp/o) $(cat /tmp/t)" >> out/times/mbt.txt
    else
      echo "$arm $(out/bin/mbt-$arm.exe | tr '\r\n' '  ')" >> out/times/mbt.txt
    fi
    out/bin/$arm$exe Binarytrees >> out/times/Binarytrees.$arm
  done
done
cat out/times/mbt.txt
for arm in $arms; do echo "== $arm"; cat out/times/Binarytrees.$arm; done

[ "$RUNNER_OS" = Linux ] || exit 0

for round in 1 2 3; do
  for arm in $arms; do
    data=/tmp/bt.$arm.$round.data
    perf record -q -e cpu-clock -F 20000 -o $data -- out/bin/$arm Binarytrees >/dev/null 2>&1
    perf script -i $data -F pid,tid,time,ip,sym,dso 2>/dev/null >> /tmp/bt.$arm.script
    [ $round = 1 ] && cp $data out/perf.$arm.data
  done
done
for arm in $arms; do
  python3 probe/.github/x86-treesgc/window.py TreeNode 20000 < /tmp/bt.$arm.script > out/window/Binarytrees.$arm.txt
  echo "== $arm"; head -30 out/window/Binarytrees.$arm.txt
  perf report -i out/perf.$arm.data --no-children -s sym 2>/dev/null | head -30 > out/window/report.$arm.txt
  for sym in $(perf report -i out/perf.$arm.data --no-children -F overhead,sym 2>/dev/null | awk '/%/ {print $3}' | head -14); do
    perf annotate -i out/perf.$arm.data --stdio -s "$sym" 2>/dev/null >> out/window/annotate.$arm.txt
  done
  rm out/perf.$arm.data
done
