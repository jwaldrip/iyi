import sys, statistics
arms = sys.argv[1].split(); rows = sys.argv[2].split()
print("| row | " + " | ".join(arms) + " | " + " | ".join(a + "/" + arms[0] for a in arms[1:]) + " |")
print("|" + "--|" * (2 * len(arms)))
for r in rows:
    t = {a: [float(x) for x in open(f"out/t.{r}.{a}").read().split()] for a in arms}
    m = {a: min(t[a]) for a in arms}
    md = {a: statistics.median(t[a]) for a in arms}
    print("| %s | " % r + " | ".join("%.3f/%.3f" % (m[a], md[a]) for a in arms) + " | " +
          " | ".join("%.3f (%.3f)" % (m[a] / m[arms[0]], md[a] / md[arms[0]]) for a in arms[1:]) + " |")
