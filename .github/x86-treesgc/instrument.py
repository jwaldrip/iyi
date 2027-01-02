import re, sys

p = sys.argv[1]
s = open(p, encoding="utf-8", newline="").read()


# bytes the marks found live, summed, beside their count
s, n = re.subn(
    r"^( +)IyiStat\.set\(IyiStat::LAST_MARKED, IyiStat\.get\(IyiStat::BYTES_MARKED\)\)\n",
    lambda m: m.group(0) + m.group(1) + "IyiStat.bump(102_u64, IyiStat.get(IyiStat::BYTES_MARKED))\n" + m.group(1) + "IyiStat.bump(103_u64, 1_u64)\n",
    s,
    flags=re.M,
)
assert n >= 2, n


def sub(old, new, count=1):
    global s
    n = s.count(old)
    assert n >= 1, old
    s = s.replace(old, new, count)


# assists: calls, objects, time
sub("""        scanned = 0_u64
        while scanned < ASSIST_OBJECTS
""", """        scanned = 0_u64
        t0 = now_ns
        while scanned < ASSIST_OBJECTS
""")
sub("""        flush_mutator(w)
        flush_live(w)
        count_out(w)
        # The mark's age""", """        flush_mutator(w)
        flush_live(w)
        count_out(w)
        IyiStat.bump(96_u64, 1_u64)
        IyiStat.bump(97_u64, scanned)
        IyiStat.bump(98_u64, now_ns &- t0)
        # The mark's age""")
sub("          LibIyiGCTable.__iyi_marking = 1_u8\n", "          IyiStat.set(99_u64, now_ns)\n          IyiStat.bump(101_u64, helpers)\n          LibIyiGCTable.__iyi_marking = 1_u8\n")
sub("            LibIyiGCTable.__iyi_marking = 0_u8\n", "            LibIyiGCTable.__iyi_marking = 0_u8\n            IyiStat.bump(100_u64, now_ns &- IyiStat.get(99_u64))\n")
open(p, "w", encoding="utf-8", newline="").write(s)
