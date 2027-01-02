#!/usr/bin/env bash
# Per case and arm: wall time of a fixed count, hardware counters if the runner
# has a PMU, cpu-clock samples per function and instruction, and callgrind
# (instructions, calls, simulated branch misses) of 400 iterations minus 0.
set -uo pipefail
cd out
mapfile -t arms < arms
cases=(
  "100 mouse moves (hit-test + hover)|100"
  "100 mouse moves, 100-rule sheet|100"
)
i=0
for c in "${cases[@]}"; do
  i=$((i + 1)); id=c$i; echo "$id $c" >> cases.txt
  for round in 1 2 3 4 5; do
    for arm in "${arms[@]}"; do
      echo "$id $arm $(CASE="$c" ITERS=20000 ./core-$arm | grep '^ITERS')" | tee -a times.txt
    done
  done
  for round in 1 2 3; do
    for arm in "${arms[@]}"; do
      echo "$id $arm one-cpu $(CASE="$c" ITERS=20000 taskset -c 1 ./core-$arm | grep '^ITERS')" | tee -a times.txt
    done
  done
  for arm in "${arms[@]}"; do
    CASE="$c" ITERS=100000 perf record -e cpu-clock -F 20000 -o $id-$arm.data -- ./core-$arm > /dev/null 2>&1
    perf report -i $id-$arm.data --no-children -g none -s sym --percent-limit 0.3 --stdio 2>/dev/null > $id-$arm.report.txt
    perf report -i $id-$arm.data --no-children -g none -s pid --stdio 2>/dev/null > $id-$arm.threads.txt
    main=$(sed -n 's/^ *[0-9.]*% *\([0-9]*\):.*/\1/p' $id-$arm.threads.txt | sort -n | head -1)
    perf report -i $id-$arm.data --tid=$main --no-children -g none -F period,sym --percent-limit 0.2 --stdio 2>/dev/null > $id-$arm.main.txt
    echo "== threads $id $arm"; cat $id-$arm.threads.txt
    : > $id-$arm.annotate.txt
    sed -n 's/^ *[0-9.]*% *\[\.\] \(.*[^ ]\) *$/\1/p' $id-$arm.report.txt | head -14 |
      while read -r s; do
        echo "#### $s" >> $id-$arm.annotate.txt
        timeout 120 perf annotate -i $id-$arm.data --stdio -s "$s" 2>/dev/null >> $id-$arm.annotate.txt
      done
    rm $id-$arm.data
    for n in 0 400; do
      CASE="$c" ITERS=$n valgrind --tool=callgrind --branch-sim=yes --dump-instr=yes \
        --callgrind-out-file=$id-$arm.cg$n ./core-$arm > $id-$arm.vg$n.txt 2>&1 || tail -20 $id-$arm.vg$n.txt
    done
  done
done
objdump -d --no-show-raw-insn core-v022 > v022.asm
objdump -d --no-show-raw-insn core-rc2 > rc2.asm
python3 ../probe/.github/perf-hover/diff.py "${arms[@]}" | tee summary.txt
