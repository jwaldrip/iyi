#!/usr/bin/env bash
# Times, task counters and perf samples of each row, each arm. Arms alternate
# within a row so a slow stretch of the runner hits all of them.
set -uo pipefail

rows=${ROWS:-"Fannkuchredux Pidigits Nbody JsonGenerate Noise Binarytrees"}
arms=$(awk '!/^#/ && NF {print $1}' probe/.github/x86-perf/arms.txt)
mkdir -p out/times out/report out/annotate
{ uname -a; lscpu; } > out/cpu.txt

for row in $rows; do
  for round in 1 2 3 4 5; do
    for arm in $arms; do
      /usr/bin/time -f "$round wall %e user %U sys %S rssKB %M minflt %R vcs %w ics %c" -a -o out/times/$row.$arm \
        out/bin/$arm $row >> out/times/$row.$arm.stdout 2>&1
    done
  done
  for arm in $arms; do
    perf stat -x, -e task-clock,context-switches,page-faults -o out/times/$row.$arm.stat out/bin/$arm $row >/dev/null 2>&1
    data=/tmp/$row.$arm.data
    perf record -q -e cpu-clock -F 20000 -o $data -- bash -c "for i in 1 2 3; do out/bin/$arm $row; done" >/dev/null 2>&1
    perf report -i $data --stdio --no-children --sort dso 2>/dev/null > out/report/$row.$arm.dso
    perf report -i $data --stdio --no-children --sort tid,dso 2>/dev/null | head -60 > out/report/$row.$arm.tid
    perf report -i $data --stdio --no-children --sort dso,symbol --percent-limit 0.3 2>/dev/null > out/report/$row.$arm.sym
    mkdir -p out/annotate/$row.$arm
    perf report -i $data --stdio --no-children --comms=$arm -F overhead,dso,symbol -t '|' --percent-limit 2 2>/dev/null |
      grep '|\[\.\]' | while IFS='|' read -r pct dso sym; do
        sym=${sym#\[.\] }
        sym=$(echo "$sym" | sed 's/[[:space:]]*$//')
        file=$(echo "$sym" | tr -c 'A-Za-z0-9_' '_' | cut -c1-100)
        timeout 120 perf annotate -i $data --stdio -s "$sym" 2>/dev/null > "out/annotate/$row.$arm/$file.txt"
        echo "$pct $sym" >> out/annotate/$row.$arm/index.txt
      done
  done
done

for f in out/times/*; do case $f in *.stdout) ;; *) echo "== $f"; cat $f ;; esac; done
