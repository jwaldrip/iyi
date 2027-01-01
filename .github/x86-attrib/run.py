# Probe, not for merging: each program, built by each arm, run in turn; the
# fastest of the rounds per line, and each arm against the first.
import os
import subprocess
import sys

rounds = 7
programs = [p.split("=", 1) for p in sys.argv[1:]]  # name=arm=binary
runs = {}
order = []
for r in range(rounds):
    for entry in (programs if r % 2 == 0 else programs[::-1]):
        program, rest = entry[0], entry[1]
        arm, binary = rest.split("=", 1)
        out = subprocess.run([binary], capture_output=True, text=True, check=True).stdout
        for line in out.splitlines():
            if line.startswith("|"):
                cells = [c.strip() for c in line.strip("|").split("|")]
                if len(cells) < 5 or not cells[2].replace(".", "").isdigit():
                    continue
                name, value = cells[0], float(cells[2])
            elif "\t" in line:
                name, value = line.split("\t")[:2]
                value = float(value)
            else:
                continue
            key = (program, name)
            if key not in order:
                order.append(key)
            runs.setdefault(key, {}).setdefault(arm, []).append(value)
arms = []
for entry in programs:
    arm = entry[1].split("=", 1)[0]
    if arm not in arms:
        arms.append(arm)
print("| program | line | " + " | ".join(arms) + " | " + " | ".join(a + "/" + arms[0] for a in arms[1:]) + " |")
print("|---|---|" + "---|" * (2 * len(arms) - 1))
for key in order:
    best = {a: min(runs[key][a]) for a in arms}
    cells = ["%g" % best[a] for a in arms] + ["%.3f" % (best[a] / best[arms[0]]) for a in arms[1:]]
    print("| " + " | ".join(list(key) + cells) + " |")
