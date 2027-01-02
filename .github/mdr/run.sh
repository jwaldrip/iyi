#!/usr/bin/env bash
# Each Markdown relayout case, each arm, five rounds with the order turned
# each round; on Linux also a perf recording per arm and case.
set -uo pipefail
cd out
exe=
[ "$RUNNER_OS" = Windows ] && exe=.exe
mapfile -t arms < arms
: > times.txt
# The whole benchmark, as the bench runs it: the heap every earlier case left.
for round in 1 2 3; do
  for arm in "${arms[@]}"; do
    ./core-$arm$exe | grep -E 'Markdown relayout|PHASE' | tr '\n' ' ' | sed "s/^/$arm full r$round /" | tee -a times.txt
    echo | tee -a times.txt
  done
done
for n in 1000 10000; do
  for round in 1 2 3 4 5; do
    order=("${arms[@]}")
    if [ $((round % 2)) = 0 ]; then order=($(printf '%s\n' "${arms[@]}" | tac)); fi
    for arm in "${order[@]}"; do
      CASE=$n ./core-$arm$exe | grep -E 'Markdown relayout|PHASE' | tr '\n' ' ' | sed "s/^/$arm r$round /" | tee -a times.txt
      echo | tee -a times.txt
    done
  done
  if [ "$RUNNER_OS" = Linux ]; then
    for arm in "${arms[@]}"; do
      CASE=$n perf record -e cpu-clock -F 20000 --call-graph=fp -o c$n-$arm.data -- ./core-$arm > c$n-$arm.out 2>&1
      perf script -i c$n-$arm.data -F ip,sym 2>/dev/null | awk 'BEGIN { RS = ""; FS = "\n" } { sub(/^[ \t]+/, "", $1); print $1 }' | sort | uniq -c | sort -rn > c$n-$arm.hist
      perf report -i c$n-$arm.data --no-children -g none -s sym --percent-limit 0.4 --stdio 2>/dev/null > c$n-$arm.report.txt
      rm c$n-$arm.data
      echo "== $n $arm"; head -30 c$n-$arm.report.txt
    done
  fi
done
