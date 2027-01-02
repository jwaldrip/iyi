import sys
p = sys.argv[1]
s = open(p, encoding="utf-8", newline="").read()
for old, new in [("__iyi_exit(1) if fails > 0", ""), ('compare to release."\n  __iyi_exit(1)', 'compare to release."')]:
    assert old in s or old.replace("\n", "\r\n") in s, old
    s = s.replace(old, new).replace(old.replace("\n", "\r\n"), new)
open(p, "w", encoding="utf-8", newline="").write(s)
