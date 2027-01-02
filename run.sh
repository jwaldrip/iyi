set -euo pipefail
mkdir -p out bin
for f in obj/*.o.gz; do
  n=$(basename $f .o.gz)
  gunzip -c $f > bin/$n.o
  cc bin/$n.o -o bin/$n -rdynamic
done
arms=$(cat arms.txt)
rows=$(cat rows.txt)
lscpu | grep 'Model name' | tee out/cpu
if [ -f mb.c ]; then gcc -O1 mb.c -o bin/mb && bin/mb > out/mb.txt && cat out/mb.txt | tee -a "$GITHUB_STEP_SUMMARY"; fi
for row in $rows; do
  for round in $(seq 1 ${ROUNDS:-7}); do
    order=$arms
    if [ $((round % 2)) = 0 ]; then order=$(echo $arms | tr ' ' '\n' | tac); fi
    for a in $order; do
      bin/$a $row | sed -n "s/^$row: ok in \([0-9.]*\)s.*/\1/p" >> out/t.$row.$a
    done
  done
done
python3 summary.py "$arms" "$rows" | tee -a "$GITHUB_STEP_SUMMARY" out/summary.txt
if [ -s perf.txt ]; then
  sudo sysctl -w kernel.perf_event_paranoid=-1 >/dev/null
  sudo sysctl -w kernel.kptr_restrict=0 >/dev/null
  while read -r row a; do
    sudo perf record -q -e cpu-clock -F 20000 -o /tmp/$a.$row.data -- bin/$a $row > /dev/null
    sudo perf report -i /tmp/$a.$row.data --sort symbol 2>/dev/null | awk 'NF && NR<=40' > out/$a.$row.report
    awk '$1+0 >= 3 && $2 == "[.]"' out/$a.$row.report | sed -E 's/^ *[0-9.]+% +\[\.\] //; s/( +-)* *$//' > /tmp/syms
    while read -r sym; do
      echo "=== $sym"
      sudo perf annotate -i /tmp/$a.$row.data --stdio -M intel --symbol="$sym" 2>/dev/null
    done < /tmp/syms > out/$a.$row.annotate || true
  done < perf.txt
fi
if [ -s callgrind.txt ]; then
  sudo apt-get update -qq >/dev/null; sudo apt-get install -y -qq valgrind >/dev/null
  while read -r row a; do
    valgrind --tool=callgrind --dump-instr=yes --branch-sim=yes --callgrind-out-file=out/cg.$a.$row bin/$a $row > /dev/null 2>&1
    gzip -9 out/cg.$a.$row
  done < callgrind.txt
fi
