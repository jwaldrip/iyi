# Per function, per iteration: callgrind counts of 400 iterations minus 0.
import re, sys, collections
def load(path):
    self_ = collections.defaultdict(lambda: collections.Counter())
    calls = collections.Counter()
    names = {}
    events = None
    fn = cfn = None
    npos = 1
    def name(spec):
        m = re.match(r"\((\d+)\)(?:\s+(.*))?$", spec)
        if not m:
            return spec
        if m.group(2):
            names[m.group(1)] = m.group(2)
        return names.get(m.group(1), m.group(1))
    skip = False
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        if line.startswith("positions:"):
            npos = len(line.split()) - 1
        elif line.startswith("events:"):
            events = line.split()[1:]
        elif line.startswith("fn="):
            fn = name(line[3:])
        elif line.startswith("cfn="):
            cfn = name(line[4:])
        elif line.startswith("calls="):
            calls[cfn] += int(line[6:].split()[0])
            skip = True
        elif line and line[0] in "0123456789+-*":
            if skip:
                skip = False
                continue
            parts = line.split()[npos:]
            for e, v in zip(events, parts):
                self_[fn][e] += int(v)
    return self_, calls

N = 400
for cid in ("c1", "c2"):
    res = {}
    for arm in sys.argv[1:]:
        a, ac = load(f"{cid}-{arm}.cg0")
        b, bc = load(f"{cid}-{arm}.cg400")
        per = {}
        for f in set(a) | set(b):
            d = {e: (b[f][e] - a[f][e]) / N for e in ("Ir", "Bc", "Bcm", "Bi", "Bim")}
            d["calls"] = (bc[f] - ac[f]) / N
            if d["Ir"] > 0.5 or d["calls"] > 0.5:
                per[f] = d
        res[arm] = per
        print(f"=== {cid} {arm}: per iteration " + " ".join(
            f"{e}={sum(d[e] for d in per.values()):.0f}" for e in ("Ir", "Bc", "Bcm", "Bi", "Bim", "calls")))
        for f, d in sorted(per.items(), key=lambda kv: -kv[1]["Ir"])[:45]:
            print(f"{d['Ir']:10.0f} Ir {d['Bc']:8.0f} Bc {d['Bcm']:6.0f} Bcm {d['Bim']:5.0f} Bim {d['calls']:8.0f} calls  {f[:150]}")
