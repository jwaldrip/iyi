#!/usr/bin/env bash
set -uo pipefail
arms=$(awk '!/^#/ && NF {print $1}' probe/.github/x86-treesgc/arms.txt)
exe=
[ "$RUNNER_OS" = Windows ] && exe=.exe
mkdir -p out/rows
[ "$RUNNER_OS" = Linux ] && lscpu > out/cpu.txt
for round in 1 2 3 4 5; do
  for row in Binarytrees RegexDna Revcomp Matmul Brainfuck2 Sudoku Base64Encode; do
    for mode in release default; do
      for arm in $arms; do
        bin=out/bin/$arm$exe
        [ $mode = default ] && bin=out/bin/d-$arm$exe
        if [ "$RUNNER_OS" = Linux ]; then
          /usr/bin/time -f "TIME cpu=%U+%S wall=%e rss=%M" -o /tmp/t $bin $row > /tmp/o
          echo "$(tr '\n' ' ' < /tmp/o) $(cat /tmp/t)" >> out/rows/$row.$mode.$arm
        else
          $bin $row | tr '\r\n' '  ' >> out/rows/$row.$mode.$arm
          echo >> out/rows/$row.$mode.$arm
        fi
      done
    done
  done
done
head -50 out/rows/*
