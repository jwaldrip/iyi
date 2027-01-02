#!/usr/bin/env bash
# Base64 rows, whole process: timings, counters, syscalls, cpu-clock samples
# by symbol and by instruction. Arms alternate within a row.
set -uo pipefail

arms=$(awk '!/^#/ && NF {print $1}' probe/.github/x86-perf/arms.txt)
mkdir -p out/times out/stat out/perf
{ uname -a; lscpu; } > out/cpu.txt

for row in Base64Decode Base64Encode; do
  for round in 1 2 3 4 5 6 7; do
    for arm in $arms; do
      out/bin/$arm $row >> out/times/$row.$arm
    done
  done
  for arm in $arms; do
    echo "== $row $arm"; cat out/times/$row.$arm | tr '\n' ' '; echo
    perf stat -r 5 -e task-clock,page-faults,context-switches,cpu-migrations -o out/stat/$row.$arm out/bin/$arm $row >/dev/null
    cat out/stat/$row.$arm
    sudo strace -f -c -o out/stat/$row.$arm.strace out/bin/$arm $row >/dev/null
    cat out/stat/$row.$arm.strace
    data=/tmp/$row.$arm.data
    perf record -q -e cpu-clock -F 20000 -o $data -- bash -c "for i in 1 2 3; do out/bin/$arm $row >/dev/null; done" 2>/dev/null
    perf report -i $data --no-children --sort comm,dso,sym --percent-limit 0.8 2>/dev/null > out/perf/$row.$arm.report
    cat out/perf/$row.$arm.report
    perf report -i $data --no-children --sort sym --percent-limit 2 -F overhead,sym 2>/dev/null | awk '/%/ {$1=""; $2=""; sub(/^ +/,""); sub(/^\[[.k]\] /,""); print}' | head -6 > /tmp/syms
    while read -r s; do
      echo "--- annotate $s"
      perf annotate -i $data --stdio -s "$s" 2>/dev/null | head -400 > out/perf/$row.$arm.annotate.tmp
      cat out/perf/$row.$arm.annotate.tmp >> out/perf/$row.$arm.annotate
    done < /tmp/syms
    rm -f $data
  done
done
