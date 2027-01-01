#!/usr/bin/env python3
"""iyi compilers against each other on one x86-64 runner.

    bench.py SUITE NAME=PATH_TO_IYI ...
    bench.py summary DIR

SUITE is `build` (clean compile times, binary and section sizes), `metric`
(sdogruyol/iyi-metric run times) or `kilim` (tuntii/kilim bench/core.iyi run
times). The first arm is the baseline; ratios are also given against an arm
named `base` when there is one. Compilers alternate within every round, in an
order that reverses from round to round. Results go to $OUT/SUITE.json (saved
after every sample) and $OUT/SUITE.md. `summary` puts the JSON files of all
jobs (DIR/<suite>-<os>-<replicate>/<suite>.json) side by side.
"""

import glob
import json
import math
import os
import platform
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time

WIN = os.name == "nt"
EXE = ".exe" if WIN else ""
REPOS = os.path.abspath(os.environ.get("REPOS", "repos"))
OUT = os.path.abspath(os.environ.get("OUT", "out"))
WORK = os.path.abspath(os.environ.get("WORK", os.path.join(tempfile.gettempdir(), "x86-bench")))
BUILD_ROUNDS = int(os.environ.get("BUILD_ROUNDS", "3"))
RUN_ROUNDS = {"release": int(os.environ.get("RELEASE_ROUNDS", "5")), "default": int(os.environ.get("DEFAULT_ROUNDS", "3"))}
MODES = {"release": ["--release"], "default": []}
# A kilim case shorter than this (ms) is a few timer ticks long.
SMALL_MS = 0.05

# name -> (repository, entry file)
PROGRAMS = {
    "metric": ("iyi-metric", "metric.iyi"),
    "kilim-core": ("kilim", "bench/core.iyi"),
    "kilim-render": ("kilim", "bench/render.iyi"),
    "kilim-todo": ("kilim", "examples/todo.iyi"),
    "iyimark": ("iyimark", "cli.iyi"),
    "iyl": ("iyl", "iyl.iyi"),
    "iytty": ("iytty", "iytty.iyi"),
    "iytm": ("iytm", "iytm.iyi"),
    "wtop": ("wtop", "wtop.iyi"),
    "itop": ("itop", "itop.iyi"),
}

arms = {}
data = {}


def save(suite):
    with open(os.path.join(OUT, suite + ".json"), "w") as f:
        json.dump(data, f, indent=1)


def order(r):
    names = list(arms)
    return names if r % 2 == 0 else names[::-1]


def pairs(names):
    """(arm, what it is measured against): every arm against the first, and those after `base` against it too."""
    out = [(a, names[0]) for a in names[1:]]
    if "base" in names[1:]:
        out += [(a, "base") for a in names[names.index("base") + 1 :]]
    return out


def geomean(values):
    values = list(values)
    return math.exp(sum(math.log(v) for v in values) / len(values)) if values else float("nan")


def run(command, cwd, env=None, timeout=1800):
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            command, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return None, time.perf_counter() - start, "", f"timed out after {timeout} s"
    return proc.returncode, time.perf_counter() - start, proc.stdout, proc.stderr


# ---------------------------------------------------------------- compiling

PE_SECTIONS = [".text", ".rdata", ".pdata"]
ELF_SECTIONS = [".text", ".rodata", ".data.rel.ro", ".eh_frame", ".eh_frame_hdr"]
SECTIONS = PE_SECTIONS if WIN else ELF_SECTIONS


def sections(path):
    """Name -> size in memory of every section of a PE or a 64-bit ELF file."""
    with open(path, "rb") as f:
        b = f.read()
    out = {}
    if b[:2] == b"MZ":
        pe = struct.unpack_from("<I", b, 0x3C)[0]
        count = struct.unpack_from("<H", b, pe + 6)[0]
        table = pe + 24 + struct.unpack_from("<H", b, pe + 20)[0]
        for at in range(table, table + 40 * count, 40):
            name = b[at : at + 8].rstrip(b"\0").decode("ascii", "replace")
            out[name] = out.get(name, 0) + struct.unpack_from("<I", b, at + 8)[0]
    elif b[:5] == b"\x7fELF\x02":
        start = struct.unpack_from("<Q", b, 0x28)[0]
        entry, count, names = struct.unpack_from("<HHH", b, 0x3A)
        headers = [struct.unpack_from("<IIQQQQ", b, start + entry * i) for i in range(count)]
        strings = headers[names][4]
        for header in headers:
            at = strings + header[0]
            name = b[at : b.index(b"\0", at)].decode("ascii", "replace")
            out[name] = out.get(name, 0) + header[5]
    return out


def compile_env(arm, program, fresh):
    """The environment of one compile: a cache of its own, with only the fetched modules in it when `fresh`."""
    warm = os.path.join(WORK, "warm", arm, program)
    cache = warm
    if fresh:
        cache = os.path.join(WORK, "cold", arm, program)
        shutil.rmtree(cache, ignore_errors=True)
        os.makedirs(cache)
        if os.path.isdir(os.path.join(warm, "mod")):
            shutil.copytree(os.path.join(warm, "mod"), os.path.join(cache, "mod"))
    os.makedirs(cache, exist_ok=True)
    return dict(os.environ, IYI_CACHE_DIR=cache)


def compile_once(arm, program, mode, source_dir, entry, out):
    os.makedirs(os.path.dirname(out), exist_ok=True)
    if os.path.exists(out):
        os.remove(out)
    env = compile_env(arm, program, True)
    code, seconds, stdout, stderr = run([arms[arm], "build", *MODES[mode], "-o", out, entry], source_dir, env)
    if code != 0 or not os.path.exists(out):
        return None, seconds, (stdout + stderr)[-3000:]
    return os.path.getsize(out), seconds, ""


def fetch_modules(arm, program, source_dir, entry):
    env = compile_env(arm, program, False)
    code, seconds, stdout, stderr = run([arms[arm], "build", "--no-codegen", entry], source_dir, env)
    if code != 0:
        print(f"{arm} {program} check failed:\n{(stdout + stderr)[-3000:]}", flush=True)


def binary(arm, program, mode):
    return os.path.join(WORK, "bin", arm, mode, program + EXE)


# ---------------------------------------------------------------- build times


def build_suite(md):
    data["times"], data["sizes"], data["sections"], data["errors"] = {}, {}, {}, {}
    for program, (repo, entry) in PROGRAMS.items():
        source_dir = os.path.join(REPOS, repo)
        for arm in arms:
            fetch_modules(arm, program, source_dir, entry)
        for mode in MODES:
            failed = set()
            for r in range(BUILD_ROUNDS):
                for arm in order(r):
                    key = f"{program}|{mode}|{arm}"
                    if arm in failed:
                        continue
                    out = binary(arm, program, mode)
                    size, seconds, error = compile_once(arm, program, mode, source_dir, entry, out)
                    if size is None:
                        failed.add(arm)
                        data["errors"][key] = error
                        print(f"{key} FAILED\n{error}", flush=True)
                    else:
                        data["times"].setdefault(key, []).append(seconds)
                        data["sizes"][key] = size
                        data["sections"][key] = sections(out)
                        print(f"{key} round {r + 1}: {seconds:.2f} s, {size} bytes", flush=True)
                    save("build")
    for mode in MODES:
        md.extend(build_tables(data, mode))
    if data["errors"]:
        md.append("\n## Build failures\n")
        for key, error in data["errors"].items():
            md.append(f"### {key}\n```\n{error}\n```")


def build_tables(d, mode):
    """The compile time, binary size and section size tables of one build job's JSON."""
    names = d["arms"]
    ratios = pairs(names)
    heads = [f"{a}/{b}" for a, b in ratios]
    md = []

    def row(label, values, fmt):
        cells = [fmt.format(values[a]) if values.get(a) else "-" for a in names]
        rel = [f"{values[a] / values[b]:.3f}" if values.get(a) and values.get(b) else "-" for a, b in ratios]
        md.append(f"| {label} | " + " | ".join(cells + rel) + " |")

    def head(title, first):
        md.append(f"\n## {title}\n")
        md.append(f"| {first} | " + " | ".join(names + heads) + " |")
        md.append("|---" * (1 + len(names) + len(heads)) + "|")

    programs = [p for p in PROGRAMS if any(f"{p}|{mode}|{a}" in d["times"] for a in names)]
    times = {
        p: {a: statistics.median(d["times"][f"{p}|{mode}|{a}"]) for a in names if f"{p}|{mode}|{a}" in d["times"] and f"{p}|{mode}|{a}" not in d["errors"]}
        for p in programs
    }
    head(f"Clean build seconds, {mode} (median)", "program")
    for p in programs:
        row(p, times[p], "{:.2f}")
    all_build = [p for p in programs if len(times[p]) == len(names)]
    row(f"**total of {len(all_build)} all build**", {a: sum(times[p][a] for p in all_build) for a in names}, "{:.2f}")
    head(f"Binary bytes, {mode}", "program")
    for p in programs:
        row(p, {a: d["sizes"].get(f"{p}|{mode}|{a}") for a in names}, "{}")
    head(f"Section bytes, {mode}", "program section")
    for p in programs:
        found = {a: d["sections"].get(f"{p}|{mode}|{a}", {}) for a in names}
        for section in PE_SECTIONS + [s for s in ELF_SECTIONS if s not in PE_SECTIONS]:
            values = {a: found[a].get(section) for a in names}
            if any(values.values()):
                row(f"{p} {section}", values, "{}")
    return md


# ---------------------------------------------------------------- run times


def table(md, title, mode, rounds, samples, statistic, unit, floor=None):
    """`samples`: case -> arm -> list of values. Writes values, ratios, spread and the geomeans."""
    names = list(arms)
    ratios = pairs(names)
    md.append(f"\n## {title}, {mode} ({statistic.__name__} of {rounds}, {unit})\n")
    md.append("| case | " + " | ".join(names + [f"{a}/{b}" for a, b in ratios] + [f"{a} max/min" for a in names]) + " |")
    md.append("|---" * (1 + 2 * len(names) + len(ratios)) + "|")
    every = [[] for _ in ratios]
    long = [[] for _ in ratios]
    for case, by_arm in samples.items():
        val = {a: statistic(by_arm[a]) for a in names if by_arm.get(a)}
        cells = [f"{val[a]:.3f}" if a in val else "-" for a in names]
        rel = []
        for i, (a, b) in enumerate(ratios):
            if val.get(a) and val.get(b):
                every[i].append(val[a] / val[b])
                if floor and val[b] >= floor:
                    long[i].append(val[a] / val[b])
                rel.append(f"{val[a] / val[b]:.3f}")
            else:
                rel.append("-")
        spread = [f"{max(by_arm[a]) / min(by_arm[a]):.2f}" if by_arm.get(a) and min(by_arm[a]) > 0 else "-" for a in names]
        md.append(f"| {case} | " + " | ".join(cells + rel + spread) + " |")
    for label, values in [("geomean ratio", every)] + ([(f"geomean ratio, cases from {floor} ms", long)] if floor else []):
        md.append(f"| **{label}** | " + " | ".join([""] * len(names) + [f"{geomean(v):.3f}" for v in values] + [""] * len(names)) + " |")


METRIC_LINE = re.compile(r"^(\w+): (ok|err)\b.*? in ([\d.]+)s, award")


def metric_suite(md):
    source = os.path.join(REPOS, "iyi-metric")
    data["samples"], data["status"], data["sizes"], data["errors"] = {}, {}, {}, {}
    only = os.environ.get("METRIC_ONLY", "").split()
    for mode in (["release"] if only else MODES):
        dirs = {}
        for arm in arms:
            d = os.path.join(WORK, "metric", mode, arm)
            os.makedirs(d, exist_ok=True)
            shutil.copy(os.path.join(source, "metric.iyi"), d)
            shutil.copy(os.path.join(source, "iyi.mod"), d)
            size, _, error = compile_once(arm, "metric", mode, d, "metric.iyi", os.path.join(d, "metric" + EXE))
            if size is None:
                sys.exit(f"{arm} {mode}: metric does not build:\n{error}")
            data["sizes"][f"{mode}|{arm}"] = size
            dirs[arm] = d
        samples = data["samples"].setdefault(mode, {})
        rounds = 15 if only else RUN_ROUNDS[mode]
        for r in range(rounds):
            for arm in order(r):
                d = dirs[arm]
                results = os.path.join(d, "results.js")
                if mode == "release":
                    if os.path.exists(results):
                        os.remove(results)
                else:
                    # A build without --release compares with the release one's times.
                    shutil.copy(os.path.join(WORK, "metric", "release", arm, "results.js"), results)
                code, stdout, stderr, seconds = 0, "", "", 0.0
                for name in (only or [None]):
                    c, s, out, err = run([os.path.join(d, "metric" + EXE)] + ([name] if name else []), d, timeout=3600)
                    code, seconds, stdout, stderr = code or c, seconds + s, stdout + out, stderr + err
                seen = 0
                for line in stdout.splitlines():
                    m = METRIC_LINE.match(line)
                    if m:
                        seen += 1
                        samples.setdefault(m[1], {}).setdefault(arm, []).append(float(m[3]))
                        data["status"][f"{mode}|{arm}|{m[1]}"] = m[2]
                print(f"{mode} {arm} round {r + 1}: exit {code}, {seen} benchmarks, {seconds:.1f} s", flush=True)
                if seen != (len(only) or 26):
                    data["errors"][f"{mode}|{arm}|{r}"] = f"exit {code}\n{stdout[-3000:]}\n{stderr[-3000:]}"
                    print(data["errors"][f"{mode}|{arm}|{r}"], flush=True)
                save("metric")
        table(md, "iyi-metric", mode, rounds, samples, min, "s, fastest as compare.py")
        table(md, "iyi-metric", mode, rounds, samples, statistics.median, "s")
    md.append("\n## metric binary bytes\n")
    md.extend(f"- {k}: {v}" for k, v in data["sizes"].items())
    bad = [k for k, v in data["status"].items() if v != "ok"]
    md.append("\nNot `ok`: " + ", ".join(bad))
    if data["errors"]:
        md.append("\nIncomplete runs: " + ", ".join(data["errors"]))


def kilim_suite(md):
    # A kilim program is over in a minute or two, so it is given more rounds than metric.
    rounds = {"release": int(os.environ.get("KILIM_RELEASE_ROUNDS", "11")), "default": int(os.environ.get("KILIM_DEFAULT_ROUNDS", "5"))}
    source = os.path.join(REPOS, "kilim")
    data["samples"], data["errors"] = {}, {}
    entry = "bench/core.iyi"
    for mode in MODES:
        built = []
        for arm in arms:
            fetch_modules(arm, "kilim-core", source, entry)
            size, _, error = compile_once(arm, "kilim-core", mode, source, entry, binary(arm, "kilim-core", mode))
            if size is None:
                data["errors"][f"core|{mode}|{arm}"] = error
                print(error, flush=True)
            else:
                built.append(arm)
        samples = data["samples"].setdefault(f"core|{mode}", {})
        for r in range(rounds[mode]):
            for arm in order(r):
                if arm not in built:
                    continue
                code, seconds, stdout, stderr = run([binary(arm, "kilim-core", mode)], source)
                for line in stdout.splitlines():
                    cells = [c.strip() for c in line.strip("|").split("|")]
                    if len(cells) == 5 and cells[1].isdigit():
                        case = f"{cells[0]} [{cells[1]}]"
                        samples.setdefault(case, {}).setdefault(arm, []).append(float(cells[2]))
                print(f"core {mode} {arm} round {r + 1}: exit {code}, {seconds:.1f} s", flush=True)
                if code != 0:
                    data["errors"][f"core|{mode}|{arm}|{r}"] = f"exit {code}\n{stdout[-3000:]}\n{stderr[-3000:]}"
                    print(data["errors"][f"core|{mode}|{arm}|{r}"], flush=True)
                save("kilim")
        table(md, "kilim bench/core.iyi", mode, rounds[mode], samples, statistics.median, "median ms per case", SMALL_MS)
    if data["errors"]:
        md.append("\n## Failures\n")
        for key, error in data["errors"].items():
            md.append(f"### {key}\n```\n{error}\n```")


# ---------------------------------------------------------------- all jobs


def job_label(directory):
    suite, rest = os.path.basename(directory).split("-", 1)
    return ("W" if rest.startswith("windows") else "L") + (rest.rsplit("-", 1)[1] if rest.startswith("windows") else "")


def summary(directory):
    """Per case, the ratios of every job side by side: W1 and W2 are the Windows replicates, L is Linux."""
    jobs = {}
    for path in sorted(glob.glob(os.path.join(directory, "*", "*.json"))):
        suite = os.path.basename(path)[:-5]
        with open(path) as f:
            jobs.setdefault(suite, {})[job_label(os.path.dirname(path))] = json.load(f)
    md = ["# x86-bench: all jobs", "", "W1, W2: Windows replicates. L: Linux. A ratio above 1 is slower than what it is measured against."]
    for suite, statistic, floor in [("metric", min, None), ("kilim", statistics.median, SMALL_MS)]:
        found = jobs.get(suite, {})
        if not found:
            md.append(f"\n**No {suite} results.**")
            continue
        labels = list(found)
        names = found[labels[0]]["arms"]
        keys = list(found[labels[0]]["samples"])
        for key in keys:
            cases = list(found[labels[0]]["samples"][key])
            for arm, against in pairs(names):
                value = {}
                for label in labels:
                    for case, by_arm in found[label]["samples"].get(key, {}).items():
                        if by_arm.get(arm) and by_arm.get(against):
                            a, b = statistic(by_arm[arm]), statistic(by_arm[against])
                            if a and b:
                                value[label, case] = (a / b, b)
                md.append(f"\n## {suite} {key}: {arm}/{against}\n")
                md.append("| case | " + " | ".join(labels) + " | verdict |")
                md.append("|---" * (len(labels) + 2) + "|")
                for case in cases:
                    cells = [f"{value[l, case][0]:.3f}" if (l, case) in value else "-" for l in labels]
                    windows = [value[l, case] for l in labels if l.startswith("W") and (l, case) in value]
                    small = floor and any(b < floor for _, b in windows)
                    everywhere = [value[l, case][0] for l in labels if (l, case) in value]
                    verdict = ""
                    if small:
                        verdict = "tiny"
                    elif against == "base":
                        # A row moves when both Windows replicates improve by more than 3%; the reverse is a regression.
                        if windows and all(r < 0.97 for r, _ in windows):
                            verdict = "moves"
                        elif windows and all(r > 1.03 for r, _ in windows):
                            verdict = "WORSE"
                    elif everywhere and all(r <= 1.0 for r in everywhere):
                        verdict = "<= 1.00"
                    elif everywhere and all(r > 1.03 for r in everywhere):
                        verdict = "slower"
                    md.append(f"| {case} | " + " | ".join(cells) + f" | {verdict} |")
                for title, keep in [("geomean", lambda c, b: True)] + ([(f"geomean from {floor} ms", lambda c, b: b >= floor)] if floor else []):
                    cells = [f"{geomean(r for (l, c), (r, b) in value.items() if l == label and keep(c, b)):.3f}" for label in labels]
                    md.append(f"| **{title}** | " + " | ".join(cells) + " | |")
    for label, d in jobs.get("build", {}).items():
        md.append(f"\n# build, {'Windows' if label.startswith('W') else 'Linux'}")
        for mode in MODES:
            md.extend(build_tables(d, mode))
    for suite, found in jobs.items():
        for label, d in found.items():
            if d.get("errors"):
                md.append(f"\n{suite} {label} errors: " + ", ".join(d["errors"]))
    return "\n".join(md) + "\n"


def write(name, text):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name + ".md"), "w", encoding="utf-8") as f:
        f.write(text)
    sys.stdout.buffer.write(text.encode("utf-8"))


def main():
    suite = sys.argv[1]
    if suite == "summary":
        write("summary", summary(sys.argv[2]))
        return
    for spec in sys.argv[2:]:
        name, path = spec.split("=", 1)
        arms[name] = os.path.abspath(path)
    os.makedirs(OUT, exist_ok=True)
    md = [f"# {suite} on {os.environ.get('RUNNER_LABEL', platform.platform())}"]
    cpu = platform.processor()
    if not WIN:
        with open("/proc/cpuinfo") as f:
            cpu = next(l.split(":", 1)[1].strip() for l in f if l.startswith("model name"))
    else:
        cpu = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor).Name"], capture_output=True, text=True
        ).stdout.strip()
    md.append(f"\nCPU: {cpu}, {os.cpu_count()} logical processors\n")
    for name, path in arms.items():
        version = subprocess.run([path, "version"], capture_output=True, text=True, errors="replace").stdout
        md.append(f"- {name}: {' / '.join(version.split(chr(10))).strip(' /')}")
    data["cpu"] = cpu
    data["arms"] = list(arms)
    {"build": build_suite, "metric": metric_suite, "kilim": kilim_suite}[suite](md)
    write(suite, "\n".join(md) + "\n")


if __name__ == "__main__":
    main()
