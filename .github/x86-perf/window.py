#!/usr/bin/env python3
"""Samples of `perf script` inside a benchmark's timed part, by symbol.

    window.py MARKER < perf-script-output

The timed part of a process is from its first to its last sample whose symbol
holds MARKER. Each process of the input is one run; the table is ms per run, for
the main thread and for the others.
"""

import collections
import re
import sys

PERIOD_MS = 1000.0 / float(sys.argv[2]) if len(sys.argv) > 2 else 0.05
marker = re.compile(sys.argv[1])
line = re.compile(r"^\s*(\d+)/(\d+)\s+([\d.]+):\s+[0-9a-f]+\s+(.*) \(([^()]*)\)\s*$")

samples = collections.defaultdict(list)
for text in sys.stdin:
    m = line.match(text)
    if m:
        pid, tid, at, sym, dso = m.groups()
        samples[int(pid)].append((float(at), int(tid), sym, dso))

runs = []
for pid, rows in samples.items():
    marked = [at for at, _, sym, _ in rows if marker.search(sym)]
    if len(marked) > 100:
        runs.append((pid, min(marked), max(marked), rows))

main = collections.Counter()
other = collections.Counter()
span = 0.0
for pid, first, last, rows in runs:
    span += (last - first) * 1000
    for at, tid, sym, dso in rows:
        if first <= at <= last:
            if "kernel" in dso:
                sym = "[kernel] " + sym
            (main if tid == pid else other)[sym] += 1

n = max(len(runs), 1)
print(f"runs {len(runs)}; timed part {span / n:.0f} ms of wall per run")
for name, table in (("main thread", main), ("other threads", other)):
    print(f"\n== {name}: {sum(table.values()) * PERIOD_MS / n:.0f} ms per run")
    for sym, count in table.most_common(45):
        print(f"{count * PERIOD_MS / n:8.1f}  {sym[:150]}")
