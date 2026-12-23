#!/usr/bin/env python3
"""Compare independently implemented workloads on macOS using /usr/bin/time -l.

Run the complete process under the machine's benchmark lock when one is in use.
The three iyi compiler executables are explicit inputs; none is built by this script.
"""
import argparse
import csv
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
WORKLOADS = ROOT / "bench/fixtures/native_speed/workloads"
LANGUAGES = {
    "c": ("c", "//"), "cpp": ("cpp", "//"), "rust": ("rs", "//"), "go": ("go", "//"),
    "zig": ("zig", "//"), "nim": ("nim", "#"), "swift": ("swift", "//"),
    "java": ("java", "//"), "crystal": ("cr", "#"),
    "node": ("js", "//"), "bun": ("js", "//"), "python": ("py", "#"),
    "iyi-native": ("iyi", "#"), "iyi-hosted": ("iyi", "#"), "iyi-022": ("iyi", "#"),
}
INTERPRETED = {"node", "bun", "python"}
AWFY_EXPECTED = {"sieve": "669", "permute": "720", "queens": "20884", "bounce": "1331",
                 "list": "65", "towers": "8191", "storage": "22420"}
AWFY_REFERENCES = {"cpp", "crystal", "java", "node", "bun", "python"}
HELLO = {
    "c": '#include <stdio.h>\nint main(void){puts("result=hello");}\n',
    "cpp": '#include <cstdio>\nint main(){std::puts("result=hello");}\n',
    "rust": 'fn main(){println!("result=hello");}\n',
    "go": 'package main\nimport "fmt"\nfunc main(){fmt.Println("result=hello")}\n',
    "zig": 'const std = @import("std");\npub fn main() void { std.debug.print("result=hello\\n", .{}); }\n',
    "nim": 'echo "result=hello"\n',
    "swift": 'print("result=hello")\n',
    "java": 'class Main { public static void main(String[] args) { System.out.println("result=hello"); } }\n',
    "crystal": 'puts "result=hello"\n',
    "iyi": 'puts "result=hello"\n',
}


def commands(lang, mode, src, out, cache, compilers):
    opt = mode == "optimized"
    if lang.startswith("iyi-"):
        return [compilers[lang], "build", *(["--release"] if opt else []), "-o", str(out), str(src)], [str(out)]
    if lang == "c":
        return ["clang", "-O3" if opt else "-O0", *([] if opt else ["-g"]), "-ffp-contract=off", str(src), "-lm", "-o", str(out)], [str(out)]
    if lang == "cpp":
        return ["clang++", "-O3" if opt else "-O0", str(src), "-o", str(out)], [str(out)]
    if lang == "rust":
        return ["rustc", "-C", "opt-level=3" if opt else "opt-level=0", "-C", "overflow-checks=yes",
                *([] if opt else ["-C", "debuginfo=2"]), str(src), "-o", str(out)], [str(out)]
    if lang == "go":
        return ["go", "build", *([] if opt else ["-gcflags=all=-N -l"]), "-o", str(out), str(src)], [str(out)]
    if lang == "zig":
        return ["zig", "build-exe", "-O", "ReleaseSafe" if opt else "Debug", "-lc", "-femit-bin=" + str(out), str(src)], [str(out)]
    if lang == "nim":
        return ["nim", "c", *(["-d:release"] if opt else []), "--hints:off", "--boundChecks:on", "--overflowChecks:on",
                "--passC:-ffp-contract=off", "--nimcache:" + str(cache / "nim"), "--out:" + str(out), str(src)], [str(out)]
    if lang == "swift":
        return ["swiftc", "-O" if opt else "-Onone", *([] if opt else ["-g"]), str(src), "-o", str(out)], [str(out)]
    if lang == "java":
        return ["javac", "-g:none" if opt else "-g", "-d", str(out.parent), str(src)], ["java", "-cp", str(out.parent), "Main"]
    if lang == "crystal":
        return ["crystal", "build", *(["--release"] if opt else []), str(src), "-o", str(out)], [str(out)]
    return None, [{"node": "node", "bun": "bun", "python": "python3"}[lang], str(src)]


def awfy_commands(lang, mode, root, workload, work):
    root = root / "benchmarks"
    name = workload.capitalize()
    out = work / "program"
    opt = mode == "optimized"
    if lang == "cpp":
        directory = root / "C++"
        files = ["src/harness.cpp", "src/deltablue.cpp", "src/memory/object_tracker.cpp", "src/richards.cpp"]
        build = ["clang++", "-O3" if opt else "-O0", "-ffp-contract=off", "-std=c++17",
                 *[str(directory / file) for file in files], "-o", str(out)]
        return build, [str(out), name, "1", "1"]
    if lang == "crystal":
        directory = root / "Crystal"
        build = ["crystal", "build", *(["--release"] if opt else []), str(directory / "harness.cr"), "-o", str(out)]
        return build, [str(out), name, "1", "1"]
    if lang == "java":
        files = sorted((root / "Java" / "src").rglob("*.java"))
        if not files:
            raise RuntimeError("AWFY Java sources are missing")
        return (["javac", "-g:none" if opt else "-g", "-d", str(work), *map(str, files)],
                ["java", "-cp", str(work), "Harness", name, "1", "1"])
    if lang in {"node", "bun"}:
        return None, [lang, str(root / "JavaScript" / "harness.js"), name, "1", "1"]
    if lang == "python":
        return None, ["python3", str(root / "Python" / "harness.py"), name, "1", "1"]
    raise RuntimeError(f"AWFY reference unavailable for {lang}")


def timed(command, env):
    if shutil.disk_usage(tempfile.gettempdir()).free < 8 * 1024 ** 3:
        raise SystemExit("Stopping benchmark: less than 8 GiB free on the temporary filesystem")
    load = os.getloadavg()
    start = time.monotonic()
    proc = subprocess.run(["/usr/bin/time", "-l", *command], env=env, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    wall = time.monotonic() - start
    if proc.returncode:
        raise RuntimeError(f"exit {proc.returncode}: {command!r}\n{proc.stderr[-4000:]}")
    cpu_match = re.search(r"([\d.]+)\s+user\s+([\d.]+)\s+sys", proc.stderr)
    rss_match = re.search(r"^\s*(\d+)\s+maximum resident set size", proc.stderr, re.M)
    if not cpu_match or not rss_match:
        raise RuntimeError(f"Cannot parse /usr/bin/time -l output:\n{proc.stderr[-4000:]}")
    return {"wall": wall, "cpu": float(cpu_match[1]) + float(cpu_match[2]),
            "rss": int(rss_match[1]), "stdout": proc.stdout, "command": command, "load": load}


def source(lang, workload, suite="native"):
    folder = "iyi" if lang.startswith("iyi-") else ("javascript" if lang in {"node", "bun"} else lang)
    if suite == "awfy":
        return HERE / "awfy" / folder / (workload + "." + LANGUAGES[lang][0])
    if folder == "iyi":
        return WORKLOADS / (workload + ".iyi")
    return HERE / folder / (workload + "." + LANGUAGES[lang][0])


def environment(cache, lang, iyi_path=ROOT / "src"):
    env = os.environ.copy()
    env.update({"LC_ALL": "C", "IYI_PATH": str(iyi_path), "IYI_CACHE_DIR": str(cache / "iyi"),
                "GOCACHE": str(cache / "go"), "CRYSTAL_CACHE_DIR": str(cache / "crystal"),
                "ZIG_LOCAL_CACHE_DIR": str(cache / "zig"), "ZIG_GLOBAL_CACHE_DIR": str(cache / "zig-global"),
                "CLANG_MODULE_CACHE_PATH": str(cache / "clang"), "SWIFT_MODULECACHE_PATH": str(cache / "swift")})
    if lang == "iyi-022":
        env.pop("IYI_PATH", None)
    env.pop("IYI_OPTS", None)
    env.pop("IYI_NATIVE_REGALLOC", None)
    return env


def summarize(samples):
    return {k: {"best": min(s[k] for s in samples), "median": statistics.median(s[k] for s in samples)}
            for k in ("wall", "cpu", "rss")}


def versions(languages, compilers):
    names = {"c": "clang", "cpp": "clang++", "rust": "rustc", "go": "go", "zig": "zig", "nim": "nim",
             "swift": "swiftc", "java": "java", "crystal": "crystal",
             "node": "node", "bun": "bun", "python": "python3"}
    result = {}
    for lang in languages:
        command = [compilers[lang] if lang.startswith("iyi-") else names[lang],
                   "version" if lang == "go" else "-version" if lang == "java" else "--version"]
        try:
            proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, timeout=15)
            result[lang] = (proc.stdout.strip().splitlines() or [f"exit {proc.returncode}"])[0]
        except (OSError, subprocess.TimeoutExpired) as exc:
            result[lang] = f"unavailable: {exc}"
    return result


def csv_rows(writer, suite, kind, row, valid):
    for index, sample in enumerate(row["samples"], 1):
        writer.writerow([suite, kind, row.get("workload", row.get("program")),
                         row["language"], row["mode"], row.get("state", ""), valid, index,
                         sample["wall"], sample["cpu"], sample["rss"], *sample["load"],
                         sample["stdout"], json.dumps(sample["command"])])


def checkpoint_csv(path, suite, kind, row):
    # An interrupted run leaves usable samples marked pending, never a false
    # claim that cross-language output validation completed.
    with path.open("a", newline="") as stream:
        csv_rows(csv.writer(stream), suite, kind, row, "pending" if kind == "runtime" else True)


def table(title, rows, keys):
    columns = keys + ["rank", "wall best/median ms", "CPU best/median ms", "RSS best/median MiB"]
    print("\n## " + title + "\n")
    print("| " + " | ".join(columns) + " |")
    print("| " + " | ".join(["---"] * len(columns)) + " |")
    grouped = {}
    for row in rows:
        key = tuple(row[k] for k in keys if k != "language")
        grouped.setdefault(key, []).append(row)
    for group in grouped.values():
        group.sort(key=lambda r: r["metrics"]["wall"]["median"])
        for rank, row in enumerate(group, 1):
            metrics = row["metrics"]
            fmt = lambda k, scale: f'{metrics[k]["best"] / scale:.2f}/{metrics[k]["median"] / scale:.2f}'
            print("| " + " | ".join(str(row[k]) for k in keys) + f' | {rank} | {fmt("wall", .001)} | {fmt("cpu", .001)} | {fmt("rss", 1048576)} |')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", required=True, help="self-built native compiler")
    parser.add_argument("--hosted", required=True, help="integration compiler built with hosted LLVM")
    parser.add_argument("--old", required=True, help="shipped 0.22.0 compiler")
    parser.add_argument("--iyi-path", type=Path, default=ROOT / "src",
                        help="integration tree's src directory for native and hosted compilers")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--languages", nargs="+", choices=list(LANGUAGES))
    parser.add_argument("--suite", choices=["native", "awfy"], default="native")
    parser.add_argument("--awfy-root", type=Path, help="checkout of smarr/are-we-fast-yet for reference runners")
    parser.add_argument("--workloads", nargs="+", help="default: all iyi workloads in the selected suite")
    parser.add_argument("--compile-programs", nargs="+", choices=["hello", "nbody"], default=["hello", "nbody"])
    parser.add_argument("--compile-only", action="store_true", help="skip workload runtime measurements")
    parser.add_argument("--skip-compile", action="store_true", help="skip compile-time measurements")
    parser.add_argument("--csv", type=Path, required=True, help="write per-sample measurements")
    parser.add_argument("--json", type=Path, help="also write raw measurements and errors as JSON")
    args = parser.parse_args()
    if args.runs < 5:
        parser.error("at least five runs are required")
    if args.compile_only and args.skip_compile:
        parser.error("--compile-only and --skip-compile cannot be combined")
    if sys.platform != "darwin":
        parser.error("/usr/bin/time -l measurement requires macOS")
    if args.suite == "awfy" and args.awfy_root is None:
        parser.error("--suite awfy requires --awfy-root")
    if args.languages is None:
        args.languages = ([lang for lang in LANGUAGES if lang != "cpp"] if args.suite == "native"
                          else ["cpp", "crystal", "java", "node", "bun", "python", "iyi-native", "iyi-hosted", "iyi-022"])
    compilers = {"iyi-native": str(Path(args.native).resolve()), "iyi-hosted": str(Path(args.hosted).resolve()), "iyi-022": str(Path(args.old).resolve())}
    runtime, compile_rows, errors, outputs, reference_checks = [], [], [], {}, {}
    workload_dir = WORKLOADS if args.suite == "native" else HERE / "awfy" / "iyi"
    workloads = args.workloads or sorted(p.stem for p in workload_dir.glob("*.iyi"))
    if not workloads:
        parser.error(f"no {args.suite} workloads found in {workload_dir}")
    start_load = os.getloadavg()
    with args.csv.open("w", newline="") as stream:
        csv.writer(stream).writerow(["suite", "kind", "workload", "language", "mode", "state", "valid", "sample",
                                     "wall_seconds", "cpu_seconds", "rss_bytes", "load_1", "load_5", "load_15",
                                     "stdout", "command"])
    tool_versions = versions(args.languages, compilers)
    print("Load average at start:", start_load, flush=True)
    print("\n## Toolchains\n")
    for lang, version in tool_versions.items():
        print(f"- {lang}: {version}")
    with tempfile.TemporaryDirectory(prefix="iyi-compare-") as tmp:
        base = Path(tmp)
        for workload in ([] if args.compile_only else workloads):
            for lang in args.languages:
                is_reference = args.suite == "awfy" and lang in AWFY_REFERENCES
                src = source(lang, workload, args.suite)
                if not is_reference and not src.is_file():
                    errors.append(f"{workload}/{lang}: missing source {src}")
                    continue
                for mode in (["interpreted"] if lang in INTERPRETED else ["debug", "optimized"]):
                    print(f"{args.suite}: {workload}/{lang}/{mode}", file=sys.stderr, flush=True)
                    try:
                        work = base / workload / lang / mode
                        work.mkdir(parents=True)
                        cache = work / "cache"
                        cache.mkdir()
                        env = environment(cache, lang, args.iyi_path.resolve())
                        if is_reference:
                            build, run = awfy_commands(lang, mode, args.awfy_root.resolve(), workload, work)
                        else:
                            build_src = work / src.name
                            shutil.copyfile(src, build_src)
                            build, run = commands(lang, mode, build_src, work / "program", cache, compilers)
                        if build:
                            timed(build, env)
                        samples = [timed(run, env) for _ in range(args.runs)]
                        if is_reference:
                            marker = re.compile(r"^" + re.escape(workload.capitalize()) + r": iterations=1 average:", re.M)
                            if not all(marker.search(s["stdout"]) and "incorrect result" not in s["stdout"].lower() for s in samples):
                                raise RuntimeError("AWFY reference did not report a successful verified run")
                            reference_checks.setdefault(workload, []).append(lang + "/" + mode)
                        else:
                            results = [re.findall(r"^result=(.*)$", s["stdout"], re.M) for s in samples]
                            if any(len(r) != 1 for r in results) or any(r != results[0] for r in results):
                                raise RuntimeError(f"missing or unstable result line: {results!r}")
                            if args.suite == "awfy" and results[0][0] != AWFY_EXPECTED.get(workload):
                                raise RuntimeError(f"AWFY expected {AWFY_EXPECTED.get(workload)}, got {results[0][0]}")
                            outputs.setdefault(workload, {})[lang + "/" + mode] = results[0][0]
                        # Interpreters have no build mode; show the same samples in
                        # both comparisons rather than hiding them in a third table.
                        for reported_mode in (("debug", "optimized") if mode == "interpreted" else (mode,)):
                            label = lang + " (interpreted)" if mode == "interpreted" else lang
                            row = {"workload": workload, "language": label, "mode": reported_mode,
                                   "metrics": summarize(samples), "samples": samples}
                            runtime.append(row)
                            checkpoint_csv(args.csv, args.suite, "runtime", row)
                    except (OSError, RuntimeError) as exc:
                        error = f"{workload}/{lang}/{mode}: {exc}"
                        errors.append(error)
                        print(error, file=sys.stderr, flush=True)
        invalid = set()
        for workload, results in outputs.items():
            if len(set(results.values())) != 1:
                errors.append(f"{workload}: result mismatch {results}")
                invalid.add(workload)
        # A wrong result is not eligible for a performance ranking; retain its
        # samples in the raw file so the failure can be investigated.
        all_runtime = runtime
        runtime = [row for row in runtime if row["workload"] not in invalid]
        # Cold uses a fresh cache and output for every sample. Edited and unchanged
        # reuse that sample's cache, output and source, in that order.
        for size in ([] if args.skip_compile else args.compile_programs):
            for lang in args.languages:
                if lang in INTERPRETED or (args.suite == "awfy" and lang == "cpp"):
                    continue
                original = source(lang, size)
                if size != "hello" and not original.is_file():
                    errors.append(f"compile/{size}/{lang}: missing source {original}")
                    continue
                for mode in ("debug", "optimized"):
                    print(f"compile: {size}/{lang}/{mode}", file=sys.stderr, flush=True)
                    samples = {"cold": [], "edited": [], "unchanged": []}
                    try:
                        for iteration in range(args.runs):
                            work = base / "compile" / size / lang / mode / str(iteration)
                            work.mkdir(parents=True)
                            src = work / ("input." + LANGUAGES[lang][0])
                            if size == "hello":
                                src.write_text(HELLO["iyi" if lang.startswith("iyi-") else lang])
                            else:
                                shutil.copyfile(original, src)
                            cache = work / "cache"
                            cache.mkdir()
                            env = environment(cache, lang, args.iyi_path.resolve())
                            build, _ = commands(lang, mode, src, work / "program", cache, compilers)
                            samples["cold"].append(timed(build, env))
                            with src.open("a") as stream:
                                stream.write("\n" + LANGUAGES[lang][1] + " edited\n")
                            samples["edited"].append(timed(build, env))
                            samples["unchanged"].append(timed(build, env))
                        for state, values in samples.items():
                            row = {"program": size, "language": lang, "mode": mode,
                                   "state": state, "metrics": summarize(values), "samples": values}
                            compile_rows.append(row)
                            checkpoint_csv(args.csv, args.suite, "compile", row)
                    except (OSError, RuntimeError) as exc:
                        error = f"compile/{size}/{lang}/{mode}: {exc}"
                        errors.append(error)
                        print(error, file=sys.stderr, flush=True)
    print("\nRanks use median wall time among measured valid rows; best and median are both shown.")
    print("Interpreted runtimes are repeated in both mode comparisons; compile time is not applicable.")
    print("CPU resolution is that of /usr/bin/time -l. RSS is the command's reported peak resident size.")
    print("Cold compilations use fresh configured compiler caches, not a flushed OS cache; edited adds a comment and unchanged repeats that build.")
    print("Compiler flags are recorded with each sample in the CSV. Arithmetic and bounds semantics are in the source ports.")
    if args.suite == "awfy":
        print("AWFY reference runners verify their own results; their stdout does not contain result= values.")
        print("Each process executes one benchmark invocation, including startup and verification.")
        print(f"AWFY source directory: {args.awfy_root.resolve()}")
        try:
            repo = subprocess.run(["git", "-C", str(args.awfy_root), "rev-parse", "--show-toplevel"],
                                  text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if repo.returncode == 0 and Path(repo.stdout.strip()).resolve() == args.awfy_root.resolve():
                revision = subprocess.run(["git", "-C", str(args.awfy_root), "rev-parse", "HEAD"],
                                          text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                print("AWFY revision:", revision.stdout.strip() if revision.returncode == 0 else "unverified")
            else:
                print("AWFY revision: unverified")
        except OSError:
            print("AWFY revision: unverified")
        print("AWFY: https://github.com/smarr/are-we-fast-yet")
    table("Runtime", runtime, ["workload", "mode", "language"])
    table("Compile", compile_rows, ["program", "mode", "state", "language"])
    end_load = os.getloadavg()
    print("\nLoad average at end:", end_load)
    if errors:
        print("\n## Missing or invalid results\n")
        for error in errors:
            print("- " + error.replace("\n", " "))
    with args.csv.open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["suite", "kind", "workload", "language", "mode", "state", "valid", "sample",
                         "wall_seconds", "cpu_seconds", "rss_bytes", "load_1", "load_5", "load_15",
                         "stdout", "command"])
        for kind, rows in (("runtime", all_runtime), ("compile", compile_rows)):
            for row in rows:
                csv_rows(writer, args.suite, kind, row, row.get("workload") not in invalid)
    if args.json:
        args.json.write_text(json.dumps({"suite": args.suite, "runtime": all_runtime, "compile": compile_rows, "outputs": outputs,
                                        "awfy_reference_checks": reference_checks,
                                        "load_start": start_load, "load_end": end_load,
                                        "compilers": compilers, "versions": tool_versions,
                                        "errors": errors}, indent=2) + "\n")
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
