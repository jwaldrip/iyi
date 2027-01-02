set -euo pipefail
mkdir -p out bin
for f in obj/*.o.gz; do n=$(basename $f .o.gz); gunzip -c $f > bin/$n.o; cc bin/$n.o -o bin/$n -rdynamic; done
arms=$(cat arms.txt); rows=$(cat rows.txt)
lscpu | grep 'Model name' | tee out/cpu
for row in $rows; do
  for round in $(seq 1 ${ROUNDS:-5}); do
    order=$arms
    if [ $((round % 2)) = 0 ]; then order=$(echo $arms | tr ' ' '\n' | tac); fi
    for a in $order; do bin/$a $row | sed -n "s/^$row: ok in \([0-9.]*\)s.*/\1/p" >> out/t.$row.$a; done
  done
done
python3 summary.py "$arms" "$rows" | tee -a "$GITHUB_STEP_SUMMARY" out/summary.txt
