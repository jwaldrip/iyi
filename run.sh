set -uo pipefail
mkdir -p out bin
gunzip -k obj/*.gz
for a in obj/*.o; do n=$(basename $a .o); cc $a -o bin/$n -rdynamic || exit 1; done
lscpu | grep 'Model name' | tee out/cpu
for round in $(seq 1 9); do
  for a in $(ls bin | shuf); do
    case $a in
      m_*) bin/$a Fannkuchredux | sed -n "s/^Fannkuchredux: ok in \([0-9.]*\)s.*/$a \1/p" >> out/h.txt ;;
      *) s=$( { TIMEFORMAT=%R; time bin/$a > /dev/null; } 2>&1 ); echo "$a $s" >> out/h.txt ;;
    esac
  done
done
cat out/h.txt | awk '{ if (!($1 in m) || $2 < m[$1]) m[$1]=$2 } END { for (k in m) print k, m[k] }' | sort
