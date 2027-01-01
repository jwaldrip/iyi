#!/usr/bin/env python3
"""iyi releases against each other on one runner.

    bench.py SUITE NAME=PATH_TO_IYI ...

SUITE is `build` (clean compile times and binary sizes), `metric`
(sdogruyol/iyi-metric run times) or `kilim` (kilim bench/*.iyi run times).
The first arm is the baseline. Compilers alternate within every round, in an
order that reverses from round to round. Results go to $OUT/SUITE.json (saved
after every sample) and $OUT/SUITE.md.
"""

import json
import math
import os
import platform
import re
import shutil
import statistics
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
    data["times"], data["sizes"], data["errors"] = {}, {}, {}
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
                    size, seconds, error = compile_once(arm, program, mode, source_dir, entry, binary(arm, program, mode))
                    if size is None:
                        failed.add(arm)
                        data["errors"][key] = error
                        print(f"{key} FAILED\n{error}", flush=True)
                    else:
                        data["times"].setdefault(key, []).append(seconds)
                        data["sizes"][key] = size
                        print(f"{key} round {r + 1}: {seconds:.2f} s, {size} bytes", flush=True)
                    save("build")
    base = next(iter(arms))
    for mode in MODES:
        built = [p for p in PROGRAMS if all(f"{p}|{mode}|{a}" in data["times"] and f"{p}|{mode}|{a}" not in data["errors"] for a in arms)]
        md.append(f"\n## Clean build seconds, {mode} (median of {BUILD_ROUNDS})\n")
        md.append("| program | " + " | ".join(arms) + " | " + " | ".join(f"{a}/{base}" for a in list(arms)[1:]) + " |")
        md.append("|---" * (2 * len(arms)) + "|")
        totals = {a: 0.0 for a in arms}
        ratios = {a: [] for a in arms}
        for p in PROGRAMS:
            med = {a: statistics.median(data["times"][f"{p}|{mode}|{a}"]) for a in arms if f"{p}|{mode}|{a}" in data["times"]}
            cells = [f"{med[a]:.2f}" if a in med else "fails" for a in arms]
            rel = []
            for a in list(arms)[1:]:
                rel.append(f"{med[a] / med[base]:.3f}" if a in med and base in med else "-")
            md.append(f"| {p} | " + " | ".join(cells + rel) + " |")
            if p in built:
                for a in arms:
                    totals[a] += med[a]
                    ratios[a].append(med[a] / med[base])
        md.append(
            f"| **total of {len(built)} all build** | "
            + " | ".join([f"{totals[a]:.2f}" for a in arms] + [f"{totals[a] / totals[base]:.3f}" for a in list(arms)[1:]])
            + " |"
        )
        md.append("| **geomean ratio** | " + " | ".join([""] * len(arms) + [f"{geomean(ratios[a]):.3f}" for a in list(arms)[1:]]) + " |")
        md.append(f"\n## Binary bytes, {mode}\n")
        md.append("| program | " + " | ".join(arms) + " | " + " | ".join(f"{a}/{base}" for a in list(arms)[1:]) + " |")
        md.append("|---" * (2 * len(arms)) + "|")
        for p in PROGRAMS:
            sizes = {a: data["sizes"].get(f"{p}|{mode}|{a}") for a in arms}
            cells = [str(sizes[a]) if sizes[a] else "fails" for a in arms]
            rel = [f"{sizes[a] / sizes[base]:.3f}" if sizes[a] and sizes[base] else "-" for a in list(arms)[1:]]
            md.append(f"| {p} | " + " | ".join(cells + rel) + " |")
    if data["errors"]:
        md.append("\n## Build failures\n")
        for key, error in data["errors"].items():
            md.append(f"### {key}\n```\n{error}\n```")


# ---------------------------------------------------------------- run times


def table(md, title, mode, rounds, samples, statistic, unit):
    """`samples`: case -> arm -> list of values. Writes values, ratios, spread and the geomean."""
    base = next(iter(arms))
    others = list(arms)[1:]
    md.append(f"\n## {title}, {mode} ({statistic.__name__} of {rounds}, {unit})\n")
    md.append(
        "| case | " + " | ".join(arms) + " | " + " | ".join(f"{a}/{base}" for a in others) + " | " + " | ".join(f"{a} max/min" for a in arms) + " |"
    )
    md.append("|---" * (3 * len(arms)) + "|")
    ratios = {a: [] for a in others}
    for case, by_arm in samples.items():
        val = {a: statistic(by_arm[a]) for a in arms if by_arm.get(a)}
        cells = [f"{val[a]:.3f}" if a in val else "-" for a in arms]
        rel = []
        for a in others:
            if a in val and base in val and val[base] > 0 and val[a] > 0:
                ratios[a].append(val[a] / val[base])
                rel.append(f"{val[a] / val[base]:.3f}")
            else:
                rel.append("-")
        spread = [f"{max(by_arm[a]) / min(by_arm[a]):.2f}" if by_arm.get(a) and min(by_arm[a]) > 0 else "-" for a in arms]
        md.append(f"| {case} | " + " | ".join(cells + rel + spread) + " |")
    md.append(
        "| **geomean ratio** | " + " | ".join([""] * len(arms) + [f"{geomean(ratios[a]):.3f}" for a in others] + [""] * len(arms)) + " |"
    )


METRIC_LINE = re.compile(r"^(\w+): (ok|err)\b.*? in ([\d.]+)s, award")


def metric_suite(md):
    source = os.path.join(REPOS, "iyi-metric")
    data["samples"], data["status"], data["sizes"], data["errors"] = {}, {}, {}, {}
    for mode in MODES:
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
        for r in range(RUN_ROUNDS[mode]):
            for arm in order(r):
                d = dirs[arm]
                results = os.path.join(d, "results.js")
                if mode == "release":
                    if os.path.exists(results):
                        os.remove(results)
                else:
                    # A build without --release compares with the release one's times.
                    shutil.copy(os.path.join(WORK, "metric", "release", arm, "results.js"), results)
                code, seconds, stdout, stderr = run([os.path.join(d, "metric" + EXE)], d, timeout=3600)
                seen = 0
                for line in stdout.splitlines():
                    m = METRIC_LINE.match(line)
                    if m:
                        seen += 1
                        samples.setdefault(m[1], {}).setdefault(arm, []).append(float(m[3]))
                        data["status"][f"{mode}|{arm}|{m[1]}"] = m[2]
                print(f"{mode} {arm} round {r + 1}: exit {code}, {seen} benchmarks, {seconds:.1f} s", flush=True)
                if seen != 26:
                    data["errors"][f"{mode}|{arm}|{r}"] = f"exit {code}\n{stdout[-3000:]}\n{stderr[-3000:]}"
                    print(data["errors"][f"{mode}|{arm}|{r}"], flush=True)
                save("metric")
        table(md, "iyi-metric", mode, RUN_ROUNDS[mode], samples, min, "s, fastest as compare.py")
        table(md, "iyi-metric", mode, RUN_ROUNDS[mode], samples, statistics.median, "s")
    md.append("\n## metric binary bytes\n")
    md.extend(f"- {k}: {v}" for k, v in data["sizes"].items())
    bad = [k for k, v in data["status"].items() if v != "ok"]
    md.append("\nNot `ok`: " + ", ".join(bad))
    if data["errors"]:
        md.append("\nIncomplete runs: " + ", ".join(data["errors"]))


def kilim_suite(md):
    # A kilim program is over in seconds, so it is given more rounds than the rest.
    RUN_ROUNDS.update(release=int(os.environ.get("KILIM_RELEASE_ROUNDS", "15")), default=int(os.environ.get("KILIM_DEFAULT_ROUNDS", "9")))
    source = os.path.join(REPOS, "kilim")
    data["samples"], data["errors"] = {}, {}
    benches = ["core"] + (["render"] if WIN else [])
    for bench in benches:
        entry = f"bench/{bench}.iyi"
        for mode in MODES:
            built = []
            for arm in arms:
                program = f"kilim-{bench}"
                fetch_modules(arm, program, source, entry)
                size, _, error = compile_once(arm, program, mode, source, entry, binary(arm, program, mode))
                if size is None:
                    data["errors"][f"{bench}|{mode}|{arm}"] = error
                    print(error, flush=True)
                else:
                    built.append(arm)
            samples = data["samples"].setdefault(f"{bench}|{mode}", {})
            for r in range(RUN_ROUNDS[mode]):
                for arm in order(r):
                    if arm not in built:
                        continue
                    code, seconds, stdout, stderr = run([binary(arm, f"kilim-{bench}", mode)], source)
                    for line in stdout.splitlines():
                        cells = [c.strip() for c in line.strip("|").split("|")]
                        if len(cells) == 5 and cells[1].isdigit():
                            case = f"{cells[0]} [{cells[1]}]"
                            samples.setdefault(case, {}).setdefault(arm, []).append(float(cells[2]))
                    print(f"{bench} {mode} {arm} round {r + 1}: exit {code}, {seconds:.1f} s", flush=True)
                    if code != 0:
                        data["errors"][f"{bench}|{mode}|{arm}|{r}"] = f"exit {code}\n{stdout[-3000:]}\n{stderr[-3000:]}"
                        print(data["errors"][f"{bench}|{mode}|{arm}|{r}"], flush=True)
                    save("kilim")
            table(md, f"kilim bench/{bench}.iyi", mode, RUN_ROUNDS[mode], samples, statistics.median, "median ms per case")
    if data["errors"]:
        md.append("\n## Failures\n")
        for key, error in data["errors"].items():
            md.append(f"### {key}\n```\n{error}\n```")


def main():
    suite = sys.argv[1]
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
    {"build": build_suite, "metric": metric_suite, "kilim": kilim_suite}[suite](md)
    text = "\n".join(md) + "\n"
    with open(os.path.join(OUT, suite + ".md"), "w", encoding="utf-8") as f:
        f.write(text)
    sys.stdout.buffer.write(text.encode("utf-8"))


if __name__ == "__main__":
    main()
