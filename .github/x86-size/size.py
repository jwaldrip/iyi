# Probe, not for merging: --release exe and section sizes, arm against arm.
import json, os, shutil, struct, subprocess, sys

WORK = os.path.abspath("out")
REPOS = os.path.abspath("repos")
PROGRAMS = {
    "metric": ("iyi-metric", "metric.iyi"),
    "kilim-core": ("kilim", "bench/core.iyi"),
    "kilim-render": ("kilim", "bench/render.iyi"),
    "kilim-todo": ("kilim", "examples/todo.iyi"),
    "iyimark": ("iyimark", "cli.iyi"),
    "iyl": ("iyl", "iyl.iyi"),
    "wtop": ("wtop", "wtop.iyi"),
}
arms = dict(a.split("=", 1) for a in sys.argv[1:])


def sections(path):
    b = open(path, "rb").read()
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    count = struct.unpack_from("<H", b, pe + 6)[0]
    table = pe + 24 + struct.unpack_from("<H", b, pe + 20)[0]
    out = {}
    for at in range(table, table + 40 * count, 40):
        name = b[at : at + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, _, raw = struct.unpack_from("<III", b, at + 8)
        out[name] = {"virtual": vsize, "raw": raw}
    return out


results = {}
for program, (repo, entry) in PROGRAMS.items():
    for arm, compiler in arms.items():
        cache = os.path.join(WORK, "cache", arm, program)
        os.makedirs(cache, exist_ok=True)
        env = dict(os.environ, IYI_CACHE_DIR=cache)
        out = os.path.join(WORK, "bin", arm, program + ".exe")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        cwd = os.path.join(REPOS, repo)
        p = subprocess.run([compiler, "build", "--release", "-o", out, entry], cwd=cwd, env=env, capture_output=True, text=True)
        if p.returncode != 0:
            print(f"{program} {arm} FAILED\n{(p.stdout + p.stderr)[-3000:]}", flush=True)
            continue
        results[f"{program}|{arm}"] = {"bytes": os.path.getsize(out), "sections": sections(out)}
        print(program, arm, results[f"{program}|{arm}"], flush=True)

json.dump(results, open(os.path.join(WORK, "sizes.json"), "w"), indent=1)
names = list(arms)
base = names[0]
md = []
for program in PROGRAMS:
    rows = [a for a in names if f"{program}|{a}" in results]
    if not rows:
        continue
    secs = []
    for a in rows:
        for s in results[f"{program}|{a}"]["sections"]:
            if s not in secs:
                secs.append(s)
    md.append(f"\n## {program}\n\n| section (virtual bytes; exe = file bytes) | " + " | ".join(rows) + " | " + " | ".join(f"{a}-{base}" for a in rows[1:]) + " |")
    md.append("|---" * (1 + len(rows) + len(rows) - 1) + "|")
    for s in ["exe"] + secs:
        v = [results[f"{program}|{a}"]["bytes"] if s == "exe" else results[f"{program}|{a}"]["sections"].get(s, {}).get("virtual", 0) for a in rows]
        md.append(f"| {s} | " + " | ".join(f"{x:,}" for x in v) + " | " + " | ".join(f"{x - v[0]:+,} ({x / v[0]:.3f})" if v[0] else f"{x - v[0]:+,}" for x in v[1:]) + " |")
open(os.path.join(WORK, "sizes.md"), "w").write("\n".join(md) + "\n")
print("\n".join(md))
