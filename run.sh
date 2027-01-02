set -uo pipefail
mkdir -p out bin
gcc -O1 h.c k.S -o bin/h || exit 1
gunzip -k obj/*.gz
for a in old new; do cc obj/$a.o -o bin/$a -rdynamic; done
lscpu | grep -E 'Model name|Flags' | cut -c1-200 | tee out/cpu
V="kllvm klflip knflip knat fnonop fnotail fnomin fguard ftune"
for round in $(seq 1 9); do
  for v in $(echo $V | tr ' ' '\n' | shuf); do bin/h $v 1 >> out/h.txt; done
  for a in old new; do s=$( { TIMEFORMAT=%R; time bin/$a > /dev/null; } 2>&1 ); echo "$a $s" >> out/h.txt; done
done
python3 - <<'EOF' | tee out/summary.txt
r={}
for l in open('out/h.txt'):
    p=l.split(); r.setdefault(p[0],[]).append(float(p[1]))
base=min(r['kllvm'])
for k,v in r.items(): print(f"{k:8} min {min(v):.4f} med {sorted(v)[len(v)//2]:.4f}  x{min(v)/base:.3f}")
EOF
