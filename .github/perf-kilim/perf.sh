#!/usr/bin/env bash
# perf-samples each case of each arm. For a case: timing rounds without perf,
# one recording, a per-address sample histogram, the per-function report and
# perf annotate of the hottest functions.
set -uo pipefail
cd out
mapfile -t arms < arms
cases=(
  "none|0"
  "100 mouse moves (hit-test + hover)|100"
  "100 mouse moves (hit-test + hover)|1000"
  "100 mouse moves, 100-rule sheet|100"
  "resolve styles (cold)|100"
  "resolve styles (cold)|1000"
  "every row starts a colour transition|100"
  "every row starts a colour transition|1000"
  "relayout after resize|100"
  "relayout after resize|1000"
  "Table sorted by text, then frame|10000"
  "Table sorted by number, then frame|10000"
  "50 keystrokes, frame after each|100"
)
: > times.tsv
i=0
for c in "${cases[@]}"; do
  i=$((i + 1))
  id=c$i
  echo "$id $c" >> cases.txt
  for round in 1 2 3; do
    for arm in "${arms[@]}"; do
      row=$(CASE="$c" ./core-$arm | grep -F "| ${c%|*} |" | head -1)
      printf '%s\t%s\t%s\t%s\n' "$id" "$arm" "$round" "$row" | tee -a times.tsv
    done
  done
  for arm in "${arms[@]}"; do
    CASE="$c" perf record -e cpu-clock -F 20000 --call-graph=fp -o $id-$arm.data -- ./core-$arm > $id-$arm.out 2>&1
    grep -F "| ${c%|*} |" $id-$arm.out
    grep ALLOC $id-$arm.out
    # The leaf of each sample: the first line of each block.
    perf script -i $id-$arm.data -F ip,sym 2>/dev/null | awk 'BEGIN { RS = ""; FS = "\n" } { sub(/^[ \t]+/, "", $1); print $1 }' | sort | uniq -c | sort -rn > $id-$arm.hist
    perf report -i $id-$arm.data --no-children -g none -s sym --percent-limit 0.4 --stdio 2>/dev/null > $id-$arm.report.txt
    perf report -i $id-$arm.data --no-children -g caller,flat -s sym --percent-limit 2 --stdio 2>/dev/null | head -400 > $id-$arm.callers.txt
    : > $id-$arm.annotate.txt
    sed -n 's/^ *[0-9.]*% *\[\.\] \(.*[^ ]\) *$/\1/p' $id-$arm.report.txt | head -10 |
      while read -r s; do
        timeout 120 perf annotate -i $id-$arm.data --stdio -s "$s" 2>/dev/null >> $id-$arm.annotate.txt
      done
    rm $id-$arm.data
    echo "== $c $arm"
    head -30 $id-$arm.report.txt
  done
done
