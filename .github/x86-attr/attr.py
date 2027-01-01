#!/usr/bin/env python3
"""attr.py NAME=PATH_TO_BT ...: each arm's bt run in each mode, arms alternating, with the process's CPU and peak memory."""
import os
import re
import shutil
import statistics
import subprocess
import sys

ROUNDS = int(os.environ.get("ROUNDS", "7"))
WINDOWS = os.name == "nt"


def run(command, cwd=None, may_fail=False):
    """(stdout, user+sys CPU seconds, peak resident MB). may_fail: the whole metric suite exits 1 for its four stale JSON expectations."""
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True, cwd=cwd)
    out = process.stdout.read()
    if WINDOWS:
        import ctypes
        from ctypes import wintypes

        process.wait()
        kernel, psapi = ctypes.windll.kernel32, ctypes.windll.psapi
        handle = wintypes.HANDLE(int(process._handle))
        times = [wintypes.FILETIME() for _ in range(4)]
        kernel.GetProcessTimes(handle, *[ctypes.byref(t) for t in times])
        cpu = sum((t.dwHighDateTime << 32 | t.dwLowDateTime) for t in times[2:]) / 1e7

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (name, ctypes.c_size_t) for name in (
                    "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
                    "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]

        counters = Counters()
        counters.cb = ctypes.sizeof(Counters)
        psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb)
        peak = counters.PeakWorkingSetSize / 2**20
        code = process.returncode
    else:
        _, status, usage = os.wait4(process.pid, 0)
        code = os.waitstatus_to_exitcode(status)
        process.returncode = code
        cpu = usage.ru_utime + usage.ru_stime
        peak = usage.ru_maxrss / 1024
    if code != 0 and not may_fail:
        sys.exit(f"{command}: exit {code}\n{out}")
    return out, cpu, peak


def main():
    arms = dict(a.split("=", 1) for a in sys.argv[1:])
    settings = [("full", []), ("collect", [])]
    if not WINDOWS and shutil.which("taskset"):
        settings += [("full", ["taskset", "-c", "0"]), ("collect", ["taskset", "-c", "0"])]
    # iyi-metric's Binarytrees, alone and in the whole suite, as x86-bench reads it.
    settings += [("metric-alone", []), ("metric-suite", [])]
    names = list(arms)
    samples = {}
    for r in range(ROUNDS):
        for mode, pin in settings:
            if mode == "metric-suite" and r >= 3:
                continue
            label = mode + (" 1cpu" if pin else "")
            order = names if r % 2 == 0 else names[::-1]
            for arm in order:
                if mode.startswith("metric"):
                    metric = os.path.abspath(arms[arm].replace("out/bin/", "out/metric/"))
                    args = ["Binarytrees"] if mode == "metric-alone" else []
                    out, cpu, peak = run(pin + [metric, *args], cwd=os.path.dirname(metric), may_fail=True)
                    found = re.search(r"^Binarytrees: ok .*?in ([\d.]+)s", out, re.M)
                    row = (float(found[1]), cpu, peak, 0, 0, 0)
                else:
                    out, cpu, peak = run(pin + [arms[arm], mode])
                    found = re.search(r"seconds=([\d.e+-]+) collections=(\d+) kept=(\d+) mapped=(\d+)", out)
                    row = (float(found[1]), cpu, peak, int(found[2]), int(found[3]), int(found[4]))
                samples.setdefault((label, arm), []).append(row)
        print(f"round {r + 1} done", flush=True)
    print(f"cpus: {os.cpu_count()}")
    print()
    print("| mode | arm | wall s (median) | wall s (min) | process CPU s | peak RSS MB | collections | kept MB | mapped MB | wall/v022 |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for label in dict.fromkeys(k[0] for k in samples):
        base = statistics.median(s[0] for s in samples[(label, names[0])])
        for arm in names:
            rows = samples[(label, arm)]
            med = statistics.median(s[0] for s in rows)
            print(f"| {label} | {arm} | {med:.3f} | {min(s[0] for s in rows):.3f} | {statistics.median(s[1] for s in rows):.3f} | "
                  f"{statistics.median(s[2] for s in rows):.0f} | {statistics.median(s[3] for s in rows):.0f} | "
                  f"{statistics.median(s[4] for s in rows) / 2**20:.1f} | {statistics.median(s[5] for s in rows) / 2**20:.0f} | {med / base:.3f} |")


main()
