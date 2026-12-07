#!/usr/bin/env python3
"""`scripts/ci_plan.py` picks the jobs that run what a pull request changed.

    python3 bench/ci_plan_exercise.py [path/to/ci_plan.py]

The planner decides what a pull request is tested by, and it was tested by
nothing. It credited a gate to a job because the gate's name sat in a
comment, so a pull request that changed only `bench/std_tls_exercise.sh`
ran `windows-std-platforms` - which never runs it - and passed. And it did
not see a gate another script runs: 483 of the 590 files under bench/ were
run by no job it knew of, so a change to a module exercise ran none of them.

Five parts. The first runs the planner as CI does, on this tree, and names
the jobs each change must and must not select. It takes the planner's path,
so it can be pointed at an older one: the planner before this fix fails the
first three checks, and has no `Reach` for the second part. The second
builds a workflow and a bench directory of its own, for the shapes this tree
only has one of: a sourced helper, a glob, a variable in a name, a program's
template, a scratch glob that must not reach everything, a name in a
comment above the next job. The third holds `bench/gates_reachable.py`'s
stricter reading - what a line *runs*, not what it names - to a command, a
comment, a message, a `$( )` in quotes, a loop, a function and Python's
strings, reads and subprocesses.

The fourth holds the self-host gates' shard deal to the same standard. Each
self-host job must run the shards of the count the driver deals, and
`bench/selfhost_gates.sh --list` must put every gate on disk in exactly one
shard. A deal that drops a gate or puts one in two is refused by the same
check. It runs no gate.

The fifth holds the plan for the mutation proofs: where darwin and Windows
prove theirs (`proof_plan`). Each rule is asked both ways, on this tree and on
a bench directory of the exercise's own; the workflow is held to the plan's
three outputs; and the driver is run on three gates of the exercise's own,
which only say what the driver handed them.
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLANNER = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "scripts" / "ci_plan.py"

failures = []


def check(what, holds, evidence=""):
    print(f"  {'ok' if holds else 'FAIL'}: {what}")
    if not holds:
        failures.append(what)
        if evidence:
            print("    " + str(evidence).replace("\n", "\n    "))


def planned(*files, base=None):
    """The reason and the selected jobs, from the planner's own command line. *base* is the base
    branch's workflow; with none, and none of CI's credentials in the environment, it cannot be read."""
    command = [sys.executable, str(PLANNER), "--event", "pull_request", "--files", *files]
    if base is not None:
        command += ["--base-workflow", str(base)]
    env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_EVENT_PATH", "GITHUB_TOKEN", "GITHUB_REPOSITORY")}
    ran = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", env=env)
    lines = ran.stdout.splitlines()
    if ran.returncode != 0 or not lines:
        return f"exit {ran.returncode}: {ran.stderr.strip()}", set()
    return lines[0], {line.strip() for line in lines[1:] if line.startswith("  ")}


print("== this tree, as CI plans it")

reason, jobs = planned("bench/std_tls_exercise.sh")
check("a module exercise selects the jobs that run every sibling",
      {"std-siblings", "windows-std-siblings", "darwin-std-siblings"} <= jobs, f"{reason}: {sorted(jobs)}")
check("and not the job that only mentions it in a comment",
      "windows-std-platforms" not in jobs, f"{reason}: {sorted(jobs)}")

reason, jobs = planned("bench/std_base64_exercise.sh")
check("an exercise no step names is still run, through the siblings",
      "std-siblings" in jobs and reason.startswith("only the compiler written in iyi"), f"{reason}: {sorted(jobs)}")

reason, jobs = planned("bench/panics.sh")
check("a gate a job runs selects that job", "windows-native" in jobs, f"{reason}: {sorted(jobs)}")
check("and both halves of the samples job, whichever half runs it",
      {"samples", "samples-surfaces"} <= jobs, f"{reason}: {sorted(jobs)}")
reason, jobs = planned("bench/lsp_soak.py")
check("the other half's gate selects both halves too",
      {"samples", "samples-surfaces"} <= jobs, f"{reason}: {sorted(jobs)}")

# Split the names so this planner test does not claim to run the files.
for name in ("wasm_browser", "wasm_node", "wasm_freestanding_exercise"):
    reason, jobs = planned("bench/" + name + ".mjs")
    check(f"{name}.mjs selects the freestanding wasm job",
          "wasm-freestanding" in jobs, f"{reason}: {sorted(jobs)}")

reason, jobs = planned("bench/" + "std_tls_exercise" + ".sh")
check("an unrelated exercise does not select freestanding wasm",
      "wasm-freestanding" not in jobs, f"{reason}: {sorted(jobs)}")

reason, jobs = planned("tools/iyi-fetch/" + "fetch.iyi")
check("the fetch helper selects its exercising jobs",
      {"samples-surfaces", "samples", "darwin"} <= jobs, f"{reason}: {sorted(jobs)}")

# Spelled in two pieces: this file runs in the docs job, and a name written
# whole in its code would be a file the docs job runs.
reason, jobs = planned("bench/" + "share_count" + ".cr")
check("a file nothing runs falls back to the fast tier",
      reason.startswith("the fast tier") and "compiler-specs" in jobs, f"{reason}: {sorted(jobs)}")

reason, jobs = planned("README.md")
check("a doc selects the docs gates alone", jobs == {"docs"}, f"{reason}: {sorted(jobs)}")

workflow_text = (ROOT / ".github" / "workflows" / "iyi.yml").read_text(encoding="utf-8")
with tempfile.TemporaryDirectory() as scratch:
    same = Path(scratch) / "same.yml"
    same.write_text(workflow_text, encoding="utf-8")
    reason, jobs = planned(".github/workflows/iyi.yml", base=same)
    check("a change to CI that edits no job runs the fast tier, and no darwin job",
          reason.startswith("the fast tier") and "compiler-specs" in jobs and not any(j.startswith("darwin") for j in jobs),
          f"{reason}: {sorted(jobs)}")
    edited = Path(scratch) / "edited.yml"
    edited.write_text(workflow_text.replace("\n  darwin:\n", "\n  darwin:\n    env: {BASE: x}\n", 1), encoding="utf-8")
    reason, jobs = planned(".github/workflows/iyi.yml", base=edited)
    check("a job the change edits runs with it, and the jobs it needs", "darwin" in jobs and "compiler-specs" in jobs,
          f"{reason}: {sorted(jobs)}")
reason, jobs = planned(".github/workflows/iyi.yml")
check("a change to CI whose base workflow cannot be read runs everything",
      reason.startswith("the change is to CI itself") and "darwin" in jobs, f"{reason}: {sorted(jobs)}")

# Each compiler component change selects macOS, Linux and Windows.
for files, what in [
    (["src/compiler/compiler.iyi"], "a self-host compiler source"),
    (["bench/selfhost_lexer_exercise.sh"], "a self-host gate"),
    (["bench/native_elf_run.sh"], "the native Linux ELF execution gate"),
    (["bench/native_pe_exercise.sh"], "the native PE linker gate"),
    (["bench/native_win64_codegen_exercise.sh"], "the x86_64 Windows codegen gate"),
    (["bench/native_win64_eh_exercise.sh"], "the x86_64 Windows exception funclet gate"),
    (["bench/fixtures/native_win64_eh/eh_core.ir"], "the Windows exception funclet fixture"),
    (["bench/fixtures/native_win64_cg/win64_abi.ir"], "a Win64 conformance fixture"),
    (["src/compiler/native/amd64/win64.iyi"], "the Win64 frame of the native backend"),
    (["bench/lib/native_pe.sh"], "the helper the COFF and PE gates share"),
    (["src/compiler/native/rt/start_windows_x86_64.ir"], "the Windows start code"),
    (["bench/native_ir_exercise.sh"], "a native compiler gate"),
    (["bench/lib/host.sh"], "the shared test-host helper"),
    (["bench/fixtures/compile_stdout.iyi"], "a fixture the self-host gates read"),
    (["bench/selfhost_gates.sh", "src/compiler/syntax/lexer.iyi"], "a mixed change to the self-host gates and the compiler"),
    (["src/compiler/ir/builder.iyi"], "an IR compiler source"),
    (["bench/" + "native_ir" + "_exercise.sh"], "the native IR gate"),
    (["bench/" + "selfhost_ir_fold" + "_exercise.iyi"], "the IR folding exercise"),
    (["bench/fixtures/" + "ir/valid/everything.ir"], "an IR fixture"),
    (["bench/" + "native_codegen" + "_exercise.sh"], "the AArch64 codegen gate"),
    (["bench/" + "native_encode" + "_exercise.sh"], "the AArch64 encoder gate"),
    (["bench/" + "native_regalloc" + "_exercise.sh"], "the register allocator gate"),
    (["src/compiler/tools/native_cg.iyi"], "the native codegen driver"),
    (["bench/fixtures/native_cg/narrow_signext.ir"], "a restored narrow codegen fixture"),
    (["bench/fixtures/native_cg/rt_stub.c"], "the native runtime comparison stub"),
    (["src/compiler/native/rt/builtins.ir"], "the native IR runtime"),
    (["bench/macro_sites.py"], "the macro-site census the macro gate runs"),
    (["bench/macro_method_table.py"], "the macro method table check the macro gate runs"),
    (["bench/macro_sites.floor"], "the macro-site floor the macro gate reads"),
    (["README.md", "src/compiler/native/rt/builtins.ir"], "a mixed documentation and native IR change"),
]:
    reason, jobs = planned(*files)
    check(f"{what} selects all three hosts, the Linux oracle and native Linux arm64 execution",
          {"selfhost", "selfhost-ir-oracle", "selfhost-darwin", "selfhost-windows", "selfhost-linux-arm64"} <= jobs,
          f"{reason}: {sorted(jobs)}")

reason, jobs = planned("src/iyi/string.iyi")
check("an ordinary prelude change does not select component-only jobs",
      not {"selfhost", "selfhost-ir-oracle", "selfhost-darwin", "selfhost-windows", "selfhost-linux-arm64"} & jobs,
      f"{reason}: {sorted(jobs)}")

# Spelled in pieces, as above. The self-host driver finds its gates by two globs; when its check of
# bench/selfhost_gates.known spelled a row's script after `bench/`, every bench script read as a file it runs.
reason, jobs = planned("bench/" + "heap_codegen" + ".sh")
check("a gate the self-host driver does not run selects its own jobs and no self-host job",
      {"heap22", "darwin-heap22", "windows-heap22"} <= jobs
      and not {"selfhost", "selfhost-darwin", "selfhost-windows", "selfhost-linux-arm64"} & jobs,
      f"{reason}: {sorted(jobs)}")

# The stage-one samples gate runs wherever the self-host jobs run; a sample change alone does not select them.
for changed in ["samples/iyi/hello.iyi", "samples/iyi/calc/parser.iyi"]:
    reason, jobs = planned(changed)
    check(f"a change to {changed} does not select component-only jobs",
          not {"selfhost", "selfhost-ir-oracle", "selfhost-darwin", "selfhost-windows", "selfhost-linux-arm64"} & jobs,
          f"{reason}: {sorted(jobs)}")

stale_jobs = {
    "iyi", "compiler-specs", "stale-rg3", "stale-callpath", "stale-equivalence", "stale-fresh",
    "stale-darwin", "stale-darwin-gates", "stale-darwin-fresh",
    "stale-windows", "stale-windows-gates", "stale-windows-fresh",
}
for changed in [
    "src/compiler/iyi/stale/check.cr",
    "src/compiler/iyi/semantic/effects.cr",
    "src/compiler/iyi/semantic/observers.cr",
    "src/compiler/iyi/build_inputs.cr",
    "src/compiler/iyi/command/test.cr",
    "src/std/observe.iyi",
    "spec/compiler/stale/check_spec.cr",
    "bench/" + "stale_" + "tests.sh",
]:
    reason, jobs = planned(changed)
    check(f"{changed} selects stale checks on all platforms",
          stale_jobs <= jobs, f"{reason}: {sorted(jobs)}")

reason, jobs = planned("src/compiler/iyi/parser.cr")
check("ordinary code selects RG3 without all native stale jobs",
      "stale-rg3" in jobs and "stale-windows" not in jobs, f"{reason}: {sorted(jobs)}")

print()
print("== a workflow and a bench directory of this exercise's own")

spec = importlib.util.spec_from_file_location("ci_plan_under_test", PLANNER)
planner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(planner)

# Execute the workflow's result command: selected jobs must have actually run.
actual_jobs = planner.parse_jobs((ROOT / ".github" / "workflows" / "iyi.yml").read_text(encoding="utf-8"))

# The Windows artifact guard is the same script the native jobs run. These
# stand-ins let the docs job ask it about bad binaries and a missing resource.
with tempfile.TemporaryDirectory() as temp:
    fixture = Path(temp)
    build = fixture / ".build"
    build.mkdir()
    tools = fixture / "bin"
    tools.mkdir()
    git = tools / "git"
    git.write_text("#!/bin/sh\ncase \"$1\" in rev-parse) echo 1234567 ;; show) echo 0 ;; *) exit 1 ;; esac\n")
    git.chmod(0o755)
    program = (
        "#!/bin/sh\n"
        "case \"$0\" in\n"
        "  *iyi.exe)\n"
        "    mode=\"$FIXTURE_IYI_MODE\"\n"
        "    printf 'iyi 0.22.0 (built on Crystal 1.22.0-dev [%s] (%s))\\n\\n' \"$FIXTURE_IYI_COMMIT\" \"$FIXTURE_IYI_DATE\"\n"
        "    ;;\n"
        "  *)\n"
        "    mode=\"$FIXTURE_MODE\"\n"
        "    printf 'Crystal 1.22.0-dev [%s] (%s)\\n\\n' \"$FIXTURE_COMMIT\" \"$FIXTURE_DATE\"\n"
        "    ;;\n"
        "esac\n"
        "[ \"$mode\" != debug ] || printf 'The compiler was not built in release mode.\\n\\n'\n"
        "case \"$0\" in *iyi.exe) ;; *) printf 'LLVM: %s\\nDefault target: x86_64-pc-windows-msvc\\n' \"$FIXTURE_LLVM\" ;; esac\n"
    )
    for name in (".build/crystal.exe", ".build/iyi.exe"):
        executable = fixture / name
        executable.write_text(program)
        executable.chmod(0o755)
    for name in (".build/crystal.rc", ".build/crystal.res"):
        (fixture / name).write_text("resource\n")
    (fixture / "Makefile.win").write_text(
        ".build/crystal.exe: Makefile.win .build/crystal.res\n"
        ".build/iyi.exe: Makefile.win\n"
        ".build/crystal.res: .build/crystal.rc\n\t@touch $@\n"
        ".build/crystal.rc: Makefile.win\n\t@touch $@\n"
    )
    guard_env = {
        **os.environ,
        "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
        "SOURCE_DATE_EPOCH": "0",
        "LLVM_VERSION": "20.1.7",
        "FIXTURE_COMMIT": "1234567",
        "FIXTURE_DATE": "1970-01-01",
        "FIXTURE_MODE": "debug",
        "FIXTURE_LLVM": "20.1.7",
        "FIXTURE_IYI_COMMIT": "1234567",
        "FIXTURE_IYI_DATE": "1970-01-01",
        "FIXTURE_IYI_MODE": "debug",
    }

    def windows_guard(changes=None, *args):
        env = guard_env.copy()
        for key, value in (changes or {}).items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        return subprocess.run(["bash", str(ROOT / "bench" / "ci_windows_build.sh"), *args],
                              cwd=fixture, env=env, capture_output=True, text=True)

    for what, changes, passes, evidence in [
        ("matching compilers pass", {}, True, "make -q says they are up to date"),
        ("another commit fails", {"FIXTURE_COMMIT": "abcdef0"}, False,
         "commit: expected 1234567, found abcdef0"),
        ("a release compiler fails", {"FIXTURE_MODE": "release"}, False,
         "build mode: expected non-release, found release or missing mode"),
        ("another LLVM fails", {"FIXTURE_LLVM": "19.1.0"}, False,
         "LLVM: expected 20.1.7, found 19.1.0"),
        ("another build date fails", {"FIXTURE_DATE": "1970-01-02"}, False,
         "build date: expected 1970-01-01, found 1970-01-02"),
        ("a wrong iyi commit fails", {"FIXTURE_IYI_COMMIT": "abcdef0"}, False,
         ".build/iyi.exe commit: expected 1234567, found abcdef0"),
        ("a wrong iyi date fails", {"FIXTURE_IYI_DATE": "1970-01-02"}, False,
         ".build/iyi.exe build date: expected 1970-01-01, found 1970-01-02"),
        ("a release iyi fails", {"FIXTURE_IYI_MODE": "release"}, False,
         ".build/iyi.exe build mode: expected non-release, found release or missing mode"),
    ]:
        ran = windows_guard(changes)
        check(f"Windows artifact: {what}", (ran.returncode == 0) == passes and evidence in ran.stdout + ran.stderr,
              ran.stdout + ran.stderr)
    src = fixture / "src"
    src.mkdir()
    (src / "SOURCE_DATE_EPOCH").write_text("86400\n")
    ran = windows_guard({"SOURCE_DATE_EPOCH": None, "FIXTURE_DATE": "1970-01-02",
                         "FIXTURE_IYI_DATE": "1970-01-02"})
    check("Windows artifact: the source epoch is used when the environment is empty",
          ran.returncode == 0, ran.stdout + ran.stderr)
    (src / "SOURCE_DATE_EPOCH").unlink()
    ran = windows_guard({"SOURCE_DATE_EPOCH": None})
    check("Windows artifact: the commit epoch is used when neither override exists",
          ran.returncode == 0, ran.stdout + ran.stderr)
    (build / "iyi.exe").unlink()
    ran = windows_guard({}, "--crystal-only")
    check("Windows artifact: the compiler-specs job needs only the hosted compiler",
          ran.returncode == 0, ran.stdout + ran.stderr)
    (fixture / ".build/crystal.res").unlink()
    ran = windows_guard({}, "--crystal-only")
    check("Windows artifact: a missing resource fails make's freshness check",
          ran.returncode != 0 and "make -q freshness: expected exit 0, found exit 1" in ran.stderr,
          ran.stdout + ran.stderr)

windows_consumers = {
    "stale-windows", "stale-windows-gates", "windows-native-gates", "windows-heap22",
    "windows-native-surfaces", "windows-std", "windows-std-platforms", "windows-gates",
    "windows-compiler-specs", "selfhost-windows",
}
for consumer in sorted(windows_consumers):
    closed = planner.close_over_needs(actual_jobs, {consumer})
    check(f"selecting {consumer} selects the Windows build", "windows-build" in closed, str(sorted(closed)))
reason, selected = planned("README.md")
check("a documentation-only change selects no Windows build",
      "windows-build" not in selected and not selected & windows_consumers, f"{reason}: {sorted(selected)}")
full, reason = planner.plan(actual_jobs, "push", "refs/heads/master", [], {})
check("a full event selects the Windows build", "windows-build" in full, f"{reason}: {sorted(full)}")
for job in ("windows-probe", "windows-collector", "windows-runtime", "windows-std-siblings"):
    closed = planner.close_over_needs(actual_jobs, {job})
    check(f"{job} keeps its existing path without the Windows build",
          "windows-build" not in closed, str(sorted(closed)))
fresh = planner.close_over_needs(actual_jobs, {"stale-windows-fresh"})
check("the fresh Windows audit still follows its own producer",
      actual_jobs["stale-windows-fresh"]["needs"] == ["plan", "stale-windows"]
      and {"stale-windows", "windows-build"} <= fresh, str(sorted(fresh)))

# These rows hold the selection contract at the planner's command line.
fast_jobs = set(planner.FAST)
selfhost_jobs = set(planner.SELFHOST)
selfhost_plan = selfhost_jobs | {"build", "darwin-build", "windows-build", "docs"}
for label, files, expected in [
    ("A1: an iyi compiler source", ["src/compiler/semantic/main_visitor.iyi"], selfhost_plan | {"format", "selfbuilt"}),
    ("A2: the native IR runtime", ["src/compiler/native/rt/builtins.ir"], selfhost_plan | {"selfbuilt"}),
    ("A3: a self-host gate", ["bench/selfhost_parser_exercise.sh"], selfhost_plan),
    ("A4: the self-host weights", ["bench/selfhost_gates.weights"], selfhost_plan),
    ("A5: a native fixture", ["bench/fixtures/native_cg/narrow_signext.ir"], selfhost_plan),
    ("A6: the host helper", ["bench/lib/host.sh"], selfhost_plan | {"selfbuilt"}),
    ("A7: an iyi test", ["test/language/x_test.iyi"], {"build", "docs", "format", "selfbuilt"}),
]:
    reason, selected = planned(*files)
    check(f"{label} selects exactly its readers and their needs", selected == expected,
          f"{reason}: got {sorted(selected)}, expected {sorted(expected)}")

# A path built from parts writes no `bench/<directory>`: bench/build_speed.py puts its
# own place and "build_speed" together to import generate_pair.py. A change to a file
# in that directory selects every job that runs the script.
build_speed_reason, build_speed_jobs = planned("bench/build_speed.py")
for nested_file in ["bench/build_speed/generate_pair.py", "bench/build_speed/hello.go"]:
    reason, selected = planned(nested_file)
    check(f"A13: {nested_file} selects every job that runs the script that builds its path from parts",
          bool(build_speed_jobs - {"docs"}) and build_speed_jobs <= selected,
          f"{reason}: got {sorted(selected)}; bench/build_speed.py is run by {sorted(build_speed_jobs)} ({build_speed_reason})")

for module, driver in [
    ("bool", "std_bool_exercise.sh"),
    ("tls", "std_tls_exercise.sh"),
    ("format", "format_exercise.sh"),
    ("socket", "socket_exercise.sh"),
]:
    driver_reason, driver_jobs = planned("bench/" + driver)
    reason, selected = planned(f"src/std/{module}.iyi")
    expected = fast_jobs | driver_jobs | {"selfbuilt"}
    check(f"std {module}: a module selects its exercise's jobs, the fast tier and the self-built job",
          selected == expected, f"{reason}: got {sorted(selected)}, expected {sorted(expected)}; {driver_reason}")
reason, selected = planned("src/std/list.iyi")
check("std list: a module without its own driver selects the fast tier and the self-built job",
      not (ROOT / "bench" / "std_list_exercise.sh").is_file() and selected == fast_jobs | {"selfbuilt"},
      f"{reason}: {sorted(selected)}")

reason, selected = planned("src/iyi/string.iyi")
check("A8: a prelude source selects the fast tier and the self-built job, and no self-host jobs",
      fast_jobs | {"selfbuilt"} <= selected and not selected & selfhost_jobs, f"{reason}: {sorted(selected)}")
reason, selected = planned("src/compiler/x.iyi", "src/compiler/iyi/parser.cr")
check("A9: mixed port and hosted compiler changes select both tiers",
      fast_jobs | selfhost_jobs <= selected, f"{reason}: {sorted(selected)}")
reason, selected = planned("scripts/ci_plan.py", base=ROOT / ".github" / "workflows" / "iyi.yml")
check("A10: a planner change selects the fast tier and self-host gates",
      fast_jobs | selfhost_jobs <= selected, f"{reason}: {sorted(selected)}")

# The job with no hosted compiler reads what the self-built compile tool compiles, and its own scripts and list.
for changed in ["test/language/x_test.iyi", "src/iyi/prelude.iyi", "src/std/bool.iyi", "src/compiler/x.iyi",
                "bench/std_bool_test.iyi", "bench/selfbuilt_tests.sh", "bench/seed_fetch.py",
                "bench/selfbuilt_tests.waits", "bench/lib/host.sh"]:
    reason, selected = planned(changed)
    check(f"a change to {changed} selects the self-built job", "selfbuilt" in selected,
          f"{reason}: {sorted(selected)}")
for changed in ["README.md", "src/compiler/iyi/parser.cr", "bench/selfhost_gates.weights"]:
    reason, selected = planned(changed)
    check(f"a change to {changed} does not select the self-built job", "selfbuilt" not in selected,
          f"{reason}: {sorted(selected)}")
check("the self-built job is outside the fast tier, and the result needs it",
      "selfbuilt" not in fast_jobs and "selfbuilt" in actual_jobs["result"]["needs"])

iyi_steps = planner.code(actual_jobs["iyi"]["text"])
docs_steps = planner.code(actual_jobs["docs"]["text"])
check("A11: the hosted compiler job no longer runs the three tree checks",
      not re.search(r"\bmake\b[^\n]*\bformat\b", iyi_steps)
      and not any(name in iyi_steps for name in ("gates_reachable.py", "language_is_named.py")))
check("A12: docs runs both compiler-independent tree checks",
      all(re.search(rf"^\s*run:\s*python3\s+bench/{name}\s*$", docs_steps, re.M)
          for name in (r"gates_reachable\.py", r"language_is_named\.py")))
format_steps = planner.code(actual_jobs["format"]["text"])
check("format is planned, required by the result, and runs the pinned stoop action after build",
      "format" in fast_jobs and "format" in actual_jobs["result"]["needs"]
      and actual_jobs["format"]["needs"] == ["plan", "build"]
      and "permissions: {contents: read, id-token: write}" in format_steps
      and "jwaldrip/stoop@f2ab95ad580f942b5666125c54469ccce980796d" in format_steps
      and "stoop run -- make format check=1" in format_steps)


def script_paths(reach, job):
    """The top-level bench files a job reaches, following the planner's caller graph."""
    callees = {}
    for callee, callers in reach.called_by.items():
        for caller in callers:
            callees.setdefault(caller, set()).add(callee)
    reached = set(reach.job_files[job])
    pending = list(reached)
    while pending:
        for callee in callees.get(pending.pop(), set()) - reached:
            reached.add(callee)
            pending.append(callee)
    return reached


def fast_reach_violations(jobs, bench, fixtures):
    """V1: the fast tier must not reach self-host bench inputs."""
    reach = planner.Reach(jobs, bench)
    fast = (set(planner.FAST) - {"docs", "format"}) & set(jobs)
    paths = ["bench/" + name for name in bench if planner.is_selfhost("bench/" + name)]
    paths += ["bench/lib/host.sh", "bench/lib/native_pe.sh"]
    violations = []
    for path in paths:
        users = reach.running_jobs(path) & fast
        if users:
            violations.append(f"{path}: {', '.join(sorted(users))}")

    # A nested fixture can be reached only when a job or its script names
    # bench/fixtures. Avoid a filesystem-wide reach walk when none does.
    fixture_ref = re.compile(r"(?<![A-Za-z0-9_])bench[/\\]fixtures(?![A-Za-z0-9_.-])")
    for job in sorted(fast):
        texts = [reach.jobs[job]] + [reach.scripts.get(name, "") for name in script_paths(reach, job)]
        if any(fixture_ref.search(text) for text in texts):
            for path in fixtures:
                if job in reach.running_jobs(path):
                    violations.append(f"{path}: {job}")
                    break
    return violations


PORT_INPUT = re.compile(
    r"(?:src[/\\]compiler[/\\][A-Za-z0-9_*${}./\\-]+\.(?:iyi|ir)\b"
    r"|\b(?:stage1|compile_native)\.iyi\b|\$\{?(?:REPO|ROOT|PWD)\}?[/\\]test[/\\])"
)
STEP_TEST_INPUT = re.compile(r"(?:^|\s)[\"']?(?:\./)?test[/\\]")


def fast_port_violations(jobs, bench, sources, make_text=None):
    """V2: the fast tier must not read the port or iyi's own tests."""
    reach = planner.Reach(jobs, bench)
    fast = (set(planner.FAST) - {"docs", "format"}) & set(jobs)
    violations = []

    def scan(label, text, step=False):
        for line in planner.code(text).splitlines():
            if PORT_INPUT.search(line) or (step and STEP_TEST_INPUT.search(line)):
                violations.append(f"{label}: {line.strip()}")

    for name, text in sources:
        scan(name, text)
    for job in sorted(fast):
        scan(f"job {job}", reach.jobs[job], step=True)
        for name in sorted(script_paths(reach, job)):
            if name in reach.scripts:
                scan(f"job {job}, bench/{name}", reach.scripts[name])

    if make_text is not None:
        # The hosted compiler's prerequisites determine which source tree it reads.
        declarations = {
            "SOURCES": [(":=", "$(shell find src -name '*.cr') src/VERSION src/IYI_VERSION")],
            "SPEC_SOURCES": [(":=", "$(shell find spec -name '*.cr')")],
            "DEPS": [("=", "$(LLVM_EXT_OBJ)"), ("=", "")],
        }
        for name, expected in declarations.items():
            pattern = rf"^[ \t]*(?:(?:override|export|private)[ \t]+)*{name}[ \t]*([:+?!]*=)[ \t]*([^\n]*)$"
            found = re.findall(pattern, make_text, re.M)
            if [(op, value.strip()) for op, value in found] != expected:
                violations.append(f"Makefile: {name} no longer has the checked inputs")
        for target in (r"\$\(O\)/\$\(CRYSTAL_BIN\)", r"\$\(O\)/iyi\$\(EXE\)"):
            found = list(re.finditer(rf"^{target}:[ \t]*([^\n]*)$", make_text, re.M))
            if len(found) != 1 or set(found[0].group(1).split()) != {"$(DEPS)", "$(SOURCES)"}:
                violations.append(f"Makefile: {target} no longer has the checked prerequisites")
            for rule in found:
                recipe = []
                for line in make_text[rule.end():].splitlines()[1:]:
                    if line and not line[0].isspace():
                        break
                    recipe.append(line)
                scan(f"Makefile: {target}", "\n".join(recipe))
    return violations


real_bench = planner.bench_texts()
for event in ("push", "schedule"):
    selected, reason = planner.plan(actual_jobs, event, "refs/heads/master", [], real_bench)
    check(f"the {event} tier starts with every planned job",
          selected == set(actual_jobs) - planner.NOT_PLANNED, f"{reason}: {sorted(selected)}")
fixtures = [path.relative_to(ROOT).as_posix() for path in (ROOT / "bench" / "fixtures").rglob("*") if path.is_file()]
v1 = fast_reach_violations(actual_jobs, real_bench, fixtures)
check("V1: no fast-tier job reaches a self-host bench input", not v1, "\n".join(v1))
hosted_sources = ((path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8", errors="ignore"))
                   for directory in ("src", "spec") for path in (ROOT / directory).rglob("*.cr") if path.is_file())
make_text = (ROOT / "Makefile").read_text(encoding="utf-8")
v2 = fast_port_violations(actual_jobs, real_bench, hosted_sources, make_text)
check("V2: the fast tier does not read the port or iyi tests", not v2, "\n".join(v2))


def probe_jobs(command):
    return planner.parse_jobs("jobs:\n  iyi:\n    steps:\n      - run: " + command + "\n")


gate_name = "selfhost_" + "x_exercise.sh"
gate_path = "bench/" + gate_name
direct_port = "./bin/iyi build src/compiler/x.iyi"
gate_bench = {gate_name: "true\n"}
v1_gate = fast_reach_violations(probe_jobs("bash " + gate_path), gate_bench, ())
v2_port = fast_port_violations(probe_jobs(direct_port), {}, ())
check("V3: V1 detects a fast job that runs a self-host gate", bool(v1_gate) and gate_path in "\n".join(v1_gate))
check("V3: V2 detects a fast job that builds the port directly",
      bool(v2_port) and "src/compiler/x.iyi" in "\n".join(v2_port))
fixture_path = "bench/fixtures/probe.iyi"
fixture_bench = {"runner.sh": 'cat "$REPO/' + fixture_path + '"\n'}
v1_fixture = fast_reach_violations(probe_jobs("bash bench/runner.sh"), fixture_bench, [fixture_path])
check("V3: V1 detects a fixture reached through a fast job's script",
      bool(v1_fixture) and fixture_path in "\n".join(v1_fixture))
check("V3: V2 detects an iyi test passed to a fast job",
      bool(fast_port_violations(probe_jobs("./bin/iyi test test/example.iyi"), {}, ())))
test_bench = {"runner.sh": 'cat "$REPO/test/example.iyi"\n'}
check("V3: V2 detects an iyi test read by a fast job's script",
      bool(fast_port_violations(probe_jobs("bash bench/runner.sh"), test_bench, ())))
check("V3: the separate declarations distinguish a port-only read and a gate-only read",
      not fast_reach_violations(probe_jobs(direct_port), {}, ())
      and not fast_port_violations(probe_jobs("bash " + gate_path), gate_bench, ()))

both_jobs = planner.parse_jobs("jobs:\n  iyi:\n    steps:\n      - run: " + direct_port
                               + "\n      - run: bash " + gate_path + "\n")
check("V3: both declarations reject a fast job that builds the port and runs a self-host gate",
      bool(fast_reach_violations(both_jobs, gate_bench, ()))
      and bool(fast_port_violations(both_jobs, gate_bench, ())))
indirect_bench = {"runner.sh": "bash " + gate_path + "\n", gate_name: direct_port + "\n"}
indirect_jobs = probe_jobs("bash bench/runner.sh")
check("V3: both declarations reject a fast job reaching a port-building gate through a script",
      bool(fast_reach_violations(indirect_jobs, indirect_bench, ()))
      and bool(fast_port_violations(indirect_jobs, indirect_bench, ())))
clean_bench = {"runner.sh": "# bash " + gate_path + "\nprintf '%s' 'module test/fixture'\n", gate_name: "true\n"}
check("V3: comments and scratch program strings do not trip either declaration",
      not fast_reach_violations(indirect_jobs, clean_bench, ())
      and not fast_port_violations(indirect_jobs, clean_bench, ()))
check("V3: V2 rejects a Crystal source reading the port",
      bool(fast_port_violations(probe_jobs("true"), {}, [("src/probe.cr", 'File.read("src/compiler/probe.iyi")')])))
changed_make = make_text.replace("src/IYI_VERSION", "src/IYI_VERSION test/probe.iyi", 1)
check("V3: V2 rejects additional hosted compiler prerequisites",
      changed_make != make_text and bool(fast_port_violations(probe_jobs("true"), {}, (), changed_make)))
added_assignment = make_text + "\nSOURCES += src/compiler/probe.iyi\n"
assignment_violations = fast_port_violations(probe_jobs("true"), {}, (), added_assignment)
check("V3: V2 detects an appended compiler source assignment",
      any("SOURCES" in item for item in assignment_violations))
added_dep = make_text + "\nDEPS += src/compiler/probe.iyi\n"
dep_violations = fast_port_violations(probe_jobs("true"), {}, (), added_dep)
check("V3: V2 detects an appended compiler dependency assignment",
      any("DEPS" in item for item in dep_violations))
target_line = "$(O)/iyi$(EXE): $(DEPS) $(SOURCES)"
changed_recipe = make_text.replace(target_line, target_line + "\n\tcat src/compiler/probe.iyi", 1)
recipe_violations = fast_port_violations(probe_jobs("true"), {}, (), changed_recipe)
check("V3: V2 detects a hosted compiler recipe reading the port",
      changed_recipe != make_text and "src/compiler/probe.iyi" in "\n".join(recipe_violations))

check("the Windows shards wait for the oracle, not the Linux shards",
      actual_jobs["selfhost-windows"]["needs"] == ["plan", "selfhost-ir-oracle", "windows-build"],
      str(actual_jobs["selfhost-windows"]["needs"]))
for selected in ("selfhost", "selfhost-windows", "selfhost-linux-arm64", "selfhost-proofs"):
    closed = planner.close_over_needs(actual_jobs, {selected})
    check(f"selecting {selected} keeps the Linux shards, their oracle and proof ledger",
          {"selfhost", "selfhost-ir-oracle", "selfhost-proofs"} <= closed, str(sorted(closed)))

# The proof ledger follows the Linux shards even when a plan selects an
# individual job, and stays out of plans that do not run those shards.
bench_files = planner.bench_texts()
for what, event, ref, files, ci_jobs, expected in [
    ("a compiler pull request", "pull_request", "", ["src/compiler/compiler.iyi"], None, True),
    ("a documentation pull request", "pull_request", "", ["README.md"], None, False),
    ("a prelude pull request", "pull_request", "", ["src/iyi/string.iyi"], None, False),
    ("a CI change selecting the Linux shards", "pull_request", "", [".github/workflows/iyi.yml"], {"selfhost"}, True),
    ("a CI change selecting the proof check", "pull_request", "", [".github/workflows/iyi.yml"], {"selfhost-proofs"}, True),
    ("a CI change selecting only the Mac shards", "pull_request", "", [".github/workflows/iyi.yml"], {"selfhost-darwin"}, False),
    ("a push to master", "push", "refs/heads/master", [], None, True),
    ("an editor tag", "push", "refs/tags/editor-v1.0.0", [], None, False),
    ("a scheduled run", "schedule", "", [], None, True),
    ("a manual dispatch", "workflow_dispatch", "", [], None, True),
]:
    chosen, why = planner.plan(actual_jobs, event, ref, files, bench_files, ci_jobs)
    check(f"{what} selects the proof ledger exactly with the Linux shards",
          ("selfhost" in chosen) == ("selfhost-proofs" in chosen) == expected,
          f"{why}: {sorted(chosen)}")

plan_text = actual_jobs["plan"]["text"]
release_runner = re.search(r"^      darwin_runner: (.+)$", plan_text, re.M)
debug_runner = re.search(r"^      darwin_debug_runner: (.+)$", plan_text, re.M)
condition = "github.repository == 'iyilang/iyi' && "
expected_debug = (release_runner.group(1).replace(
    condition, condition + "vars.DARWIN_DEBUG_JOBS_ON_MACS == 'true' && ", 1)
    if release_runner else "")
check("the debug runner adds only its opt-in to the release runner's protections",
      bool(release_runner and debug_runner and condition in release_runner.group(1)
           and debug_runner.group(1) == expected_debug))
for job in ("stale-darwin", "stale-darwin-gates", "stale-darwin-fresh",
            "darwin-std-siblings", "darwin-std", "darwin-heap22"):
    check(f"{job} uses the debug runner",
          "runs-on: ${{ fromJSON(needs.plan.outputs.darwin_debug_runner) }}" in actual_jobs[job]["text"])
for job in ("darwin-build", "darwin", "selfhost-darwin"):
    check(f"{job} uses the release runner",
          "runs-on: ${{ fromJSON(needs.plan.outputs.darwin_runner) }}" in actual_jobs[job]["text"])
result_lines = actual_jobs["result"]["text"].splitlines()
command_lines = []
for line in result_lines[result_lines.index("        run: |") + 1:]:
    if line.strip() and not line.startswith("          "):
        break
    command_lines.append(line[10:])
result_command = "\n".join(command_lines)
for what, selected, verdicts, passes in [
    ("selected success permits unselected skips", ["probe"], {"probe": "success", "unused": "skipped"}, True),
    ("a selected skip blocks the result", ["probe"], {"probe": "skipped"}, False),
    ("a missing selected job blocks the result", ["probe"], {}, False),
    ("a skipped plan blocks the result", ["probe"], {"plan": "skipped", "probe": "success"}, False),
    ("an intentionally empty plan can pass", [], {"unused": "skipped"}, True),
]:
    results = {name: {"result": verdict} for name, verdict in verdicts.items()}
    results.setdefault("plan", {"result": "success"})["outputs"] = {"jobs": json.dumps(selected)}
    ran = subprocess.run(["bash", "-c", result_command], cwd=ROOT, capture_output=True, text=True,
                         env={**os.environ, "RESULTS": json.dumps(results)})
    check(what, (ran.returncode == 0) == passes, ran.stdout + ran.stderr)

if not hasattr(planner, "Reach"):
    check("the planner reads what runs what (`Reach`)", False, f"{PLANNER} has no Reach")
else:
    # The native jobs deliberately run the same Bash bodies. Keep that
    # contract when a later edit adds or changes a stale gate on one OS.
    real_jobs = planner.parse_jobs((ROOT / ".github/workflows/iyi.yml").read_text(encoding="utf-8"))

    def step_run(job, name):
        for step in real_jobs[job]["text"].split("\n      - name: ")[1:]:
            lines = step.splitlines()
            if lines[0].strip('"') != name:
                continue
            for index, line in enumerate(lines[1:], 1):
                if line.startswith("        run: "):
                    value = line[len("        run: "):]
                    if value != "|":
                        return value
                    body = []
                    for body_line in lines[index + 1:]:
                        if body_line and not body_line.startswith("          "):
                            break
                        body.append(body_line[10:] if body_line else "")
                    return "\n".join(body).rstrip()
        return None

    for jobs_and_steps in [
        (["iyi", "stale-darwin", "stale-windows"], [
            "Stale test acceptance suite",
            "Stale receipt digest, RG8 oracle, and evidence self-tests",
            "Export fresh run receipts",
        ]),
        (["stale-callpath", "stale-darwin-gates", "stale-windows-gates"], [
            "Link once, RG4, the reach walk, the key's phases, RG8 and RG9",
            "Suite speed under the audit, 20 tests",
            "Two processes record into one store",
        ]),
        (["stale-equivalence", "stale-darwin-gates", "stale-windows-gates"], [
            "RG2, RG2a, RG2r and RG5, with no program excluded",
        ]),
        (["stale-fresh", "stale-darwin-fresh", "stale-windows-fresh"], [
            "Producer receipts on a fresh runner: hit on an equal profile, refused on another",
            "Shadow audit fresh execution and export",
            "The runner's own receipts hit on an emptied store",
            "Planted hidden-read shadow-audit proof",
            "Master snapshot path and Actions API proof",
            "RG1 and RG7 with the producer compiler",
            "RG9 CallPathFp on the fresh runner",
            "Download master snapshot for git-diff audit",
            "Master snapshot git-diff self-check",
            "Census and overhead measurements",
            "Prepare audited master receipt snapshot",
            "Prepare empty master snapshot after disagreement",
        ]),
    ]:
        platforms, steps = jobs_and_steps
        for name in steps:
            bodies = [step_run(job, name) for job in platforms]
            check(f"same stale step on three platforms: {name}",
                  all(body is not None for body in bodies) and len(set(bodies)) == 1,
                  f"{platforms}: {bodies}")

    workflow = """jobs:
  plan:
    runs-on: x
  docs:
    needs: plan
    steps:
      - run: true
  alpha:
    needs: plan
    steps:
      - run: bash bench/runner.sh
  # bench/only_in_comment.sh is named here, above beta, and runs nowhere.
  beta:
    needs: [plan, alpha]
    steps:
      # bash bench/runner.sh, once, before it moved to alpha
      - run: bash bench/direct.sh
  result:
    needs: [docs, alpha, beta]
"""
    bench = {
        "runner.sh": 'for s in "$REPO"/bench/std_*_exercise.sh; do bash "$s"; done\n',
        "std_one_exercise.sh": 'MODULE=one\n. "$(dirname "$0")/helper.sh"\n',
        "helper.sh": 'TEST="$REPO/bench/std_${MODULE}_test.iyi"\n"$IYI" test "$TEST"\n',
        "std_one_test.iyi": 'test "page" { assert_eq "x", Eiy.render("std_one.eiy") }\n',
        "std_one.eiy": "<%= 1 %>\n",
        "direct.sh": 'for f in "$WORK"/*.iyi; do :; done\n# bash bench/lonely.sh\n',
        "only_in_comment.sh": "true\n",
        "lonely.sh": "true\n",
        "other.iyi": 'puts "nothing runs this"\n',
    }
    reach = planner.Reach(planner.parse_jobs(workflow), bench)
    for path, expected, what in [
        ("bench/std_one_exercise.sh", {"alpha"}, "a sibling, through the runner's glob"),
        ("bench/helper.sh", {"alpha"}, "a sourced helper, through what sources it"),
        ("bench/std_one_test.iyi", {"alpha"}, "a test a helper names with a variable"),
        ("bench/std_one.eiy", {"alpha"}, "a template its program reads"),
        ("bench/runner.sh", {"alpha"}, "a script named in code, not in a comment of another job"),
        ("bench/direct.sh", {"beta"}, "a script one job names"),
        ("bench/only_in_comment.sh", set(), "a name in a comment above a job"),
        ("bench/lonely.sh", set(), "a name in a script's comment"),
        ("bench/other.iyi", set(), "a program a scratch-directory glob does not reach"),
    ]:
        found = reach.running_jobs(path)
        check(f"{what}: {path} -> {sorted(expected) or 'nothing'}", found == expected, f"got {sorted(found)}")

    nested_jobs = planner.parse_jobs("jobs:\n  alpha:\n    steps:\n      - run: bash bench/runner.sh\n")
    for what, script, path, expected in [
        ("a scratch fixture glob", 'for f in "$WORK"/fixtures/*.bz2; do :; done',
         "bench/fixtures/a.iyi", set()),
        ("a variable fixture name", 'input="$REPO/bench/fixtures/$name.iyi"',
         "bench/fixtures/a.iyi", {"alpha"}),
        ("a variable name with another extension", 'input="$REPO/bench/fixtures/$name.iyi"',
         "bench/fixtures/a.ir", set()),
        ("the fixture directory", 'FIX="$REPO/bench/fixtures"',
         "bench/fixtures/a.ir", {"alpha"}),
        ("a fixture word without the directory", 'echo "the five fixtures keep"',
         "bench/fixtures/a.iyi", set()),
        ("a sourced library", '. "$REPO/bench/lib/host.sh"',
         "bench/lib/host.sh", {"alpha"}),
        ("another library", '. "$REPO/bench/lib/host.sh"',
         "bench/lib/mutation.sh", set()),
        ("a Windows library path", r'call bench\lib\host.sh',
         "bench/lib/host.sh", {"alpha"}),
        ("a path built from the script's own place",
         'sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "build_speed"))',
         "bench/build_speed/generate_pair.py", {"alpha"}),
        ("a path built from bench, which reaches the whole directory",
         'hello_go = ROOT / "bench" / "build_speed" / "hello.go"',
         "bench/build_speed/generate_pair.py", {"alpha"}),
        ("a work directory with a bench directory's name",
         'os.makedirs(os.path.join(work, "lib"), exist_ok=True)',
         "bench/lib/host.sh", set()),
    ]:
        nested = planner.Reach(nested_jobs, {"runner.sh": script})
        found = nested.running_jobs(path)
        check(f"nested reach: {what}", found == expected, f"got {sorted(found)}")

    # The planner follows two shapes of a path built from parts: a bench directory's
    # name in quotes on a line that starts from `__file__` or from "bench". Any other
    # shape (`HERE / "fixtures"`, `os.path.join(here, "lib")`) is a read it cannot
    # follow, and a change to the directory would skip the jobs that run the script.
    # Each such line in this tree is followed, or is listed here as a directory of
    # the same name somewhere else.
    not_a_bench_directory = {
        ("agent_loop.py", "lib"): "the work directory's lib",
        ("stale_chmod_failure.sh", "lib"): "the scratch repository's lib",
        ("stale_dir_exists.sh", "lib"): "the scratch repository's lib",
    }

    def unfollowed_parts(reach, directories, listed):
        """The scripts that build a path with a bench directory's name as a quoted part and
        whose jobs a change to that directory's files would not select, and the listed rows
        that a line still meets."""
        unfollowed, met = [], set()
        for directory, files in sorted(directories.items()):
            part = re.compile(rf"""(?:/[ \t]*|\bjoin\([^()\n]*,[ \t]*)(["']){re.escape(directory)}\1""")
            for name, text in sorted(reach.scripts.items()):
                if not part.search(text):
                    continue
                if (name, directory) in listed:
                    met.add((name, directory))
                    continue
                owners = reach.running_jobs("bench/" + name)
                for path in dict.fromkeys(files[:1] + files[-1:]):
                    lost = owners - reach.running_jobs(path)
                    if lost:
                        unfollowed.append(f'bench/{name} builds a path with "{directory}": '
                                          f"{path} changes without {sorted(lost)}")
        return unfollowed, met

    real_reach = planner.Reach(real_jobs, planner.bench_texts(ROOT / "bench"))
    directories = {}
    for found_file in sorted((ROOT / "bench").rglob("*")):
        if (found_file.is_file() and found_file.parent != ROOT / "bench"
                and "__pycache__" not in found_file.parts):
            relative = found_file.relative_to(ROOT).as_posix()
            directories.setdefault(relative.split("/")[1], []).append(relative)
    unfollowed, met = unfollowed_parts(real_reach, directories, not_a_bench_directory)
    check("every path built from parts into a bench directory is one the planner follows",
          not unfollowed, "\n".join(unfollowed))
    check("every row listed as another directory of the same name is still such a line",
          met == set(not_a_bench_directory), f"rows no line meets: {sorted(set(not_a_bench_directory) - met)}")
    parts_jobs = planner.parse_jobs("jobs:\n  alpha:\n    steps:\n      - run: python3 bench/runner.py\n")
    for what, script, expected in [
        ("a path from a name set on another line is reported",
         'HERE = pathlib.Path(__file__).resolve().parent\nsys.path.insert(0, str(HERE / "data"))\n', 1),
        ("a path joined from a name set on another line is reported",
         'here = os.path.dirname(os.path.abspath(__file__))\nopen(os.path.join(here, "data", "x.txt"))\n', 1),
        ("a path from the script's own place on one line is followed",
         'sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "data"))\n', 0),
    ]:
        planted, _ = unfollowed_parts(planner.Reach(parts_jobs, {"runner.py": script}),
                                      {"data": ["bench/data/x.txt"]}, {})
        check(f"parts: {what}", len(planted) == expected, "\n".join(planted) or "nothing reported")

    selected, reason = planner.plan(planner.parse_jobs(workflow), "pull_request", "", ["bench/std_one.eiy"], bench)
    check("a plan of one bench file is its jobs, what they need, and the docs gates",
          selected == {"alpha", "docs"} and reason.startswith("only the compiler written in iyi"), f"{reason}: {sorted(selected)}")

    # The Windows native loop selects every bench/*.iyi except its named
    # exclusions. A wasm-only fixture must remain reached by its wasm driver
    # without being fed to the native compiler.
    jobs = planner.parse_jobs((ROOT / ".github/workflows/iyi.yml").read_text())
    native = jobs["windows-native-gates"]["text"]
    skip_list = re.search(r"\$skip\s*=\s*@\((.*?)\)", native, re.S | re.I)
    loop = re.search(r"Get-ChildItem\s+bench\\\*\.iyi", native, re.I)
    gate = re.search(r"\$skip\s+-contains\s+\$program\.Name", native, re.I)
    skipped = set(re.findall(r'"([^"]+\.iyi)"', skip_list.group(1))) if skip_list else set()
    target = "wasm_" + "freestanding_" + "exercise.iyi"
    check("Windows native enumeration excludes the freestanding wasm fixture",
          bool(loop and gate) and target in skipped, f"skip list: {sorted(skipped)}")
    task_target = "wasm_" + "tasks_" + "exercise.iyi"
    check("Windows native enumeration excludes the JSPI task fixture",
          bool(loop and gate) and task_target in skipped, f"skip list: {sorted(skipped)}")
    check("Windows native enumeration still includes a native exercise",
          bool(loop and gate) and "std_time_exercise.iyi" not in skipped)
    reason, jobs = planned("bench/" + target)
    check("the freestanding wasm fixture still selects its own runner",
          "wasm-freestanding" in jobs, f"{reason}: {sorted(jobs)}")
    aead_speed = "wasm_" + "aead_" + "speed.iyi"
    check("Windows native enumeration excludes the browser AES benchmark",
          bool(loop and gate) and aead_speed in skipped, f"skip list: {sorted(skipped)}")
    reason, jobs = planned("bench/" + aead_speed)
    check("the browser AES benchmark still selects its own runner",
          "wasm-freestanding" in jobs, f"{reason}: {sorted(jobs)}")
    vector_target = "uint64x2_" + "exercise.iyi"
    check("Windows native enumeration excludes the wasm-only SIMD vector fixture",
          bool(loop and gate) and vector_target in skipped, f"skip list: {sorted(skipped)}")
    reason, jobs = planned("bench/" + vector_target)
    check("the wasm-only SIMD vector fixture still selects its own runner",
          "wasm-freestanding" in jobs, f"{reason}: {sorted(jobs)}")
    reason, jobs = planned("bench/" + task_target)
    check("the JSPI task fixture still selects its own runner",
          "wasm-freestanding" in jobs, f"{reason}: {sorted(jobs)}")

print()
print("== and the reach gate, which asks the stricter question: what runs it")

# `bench/gates_reachable.py` reads names the planner's way and then asks
# whether a line runs what it names. A planner may choose too many jobs; that
# gate may not count too much as run, or an unrun gate passes it. It counted
# a comment, a message and a list of strings once.
spec = importlib.util.spec_from_file_location("gates_reachable_under_test", ROOT / "bench" / "gates_reachable.py")
gates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gates)
names = ["x.sh", "y.py", "z.iyi", "std_a_exercise.sh", "std_b_exercise.sh"]
for text, python, expected, what in [
    ("bash bench/x.sh\n", False, {"x.sh"}, "a command"),
    ("# bash bench/x.sh\n", False, set(), "a comment"),
    ('echo "  then bash bench/x.sh by hand"\n', False, set(), "a message"),
    ('out="$("$PY" "$REPO/bench/y.py" arg)"\n', False, {"y.py"}, "a command inside a quoted $( )"),
    ('if ! "$IYI" build -o p "$REPO/bench/z.iyi"; then\n', False, {"z.iyi"}, "a build after `if !`"),
    ('for s in "$REPO"/bench/std_*_exercise.sh; do\n  bash "$s"\ndone\n', False,
     {"std_a_exercise.sh", "std_b_exercise.sh"}, "a loop's files, run through its variable"),
    ('for s in "$REPO"/bench/std_*_exercise.sh; do\n  echo "$s"\ndone\n', False, set(), "a loop that only prints"),
    ('check() {\n  "$IYI" run "$1"\n}\ncheck "$REPO/bench/z.iyi"\n', False, {"z.iyi"}, "a call of a function that runs"),
    ('LISTED = ["x.sh", "y.py"]\n', True, set(), "a list of strings"),
    ('source = (REPO / "bench/y.py").read_text()\n', True, set(), "a file read for its text"),
    ('subprocess.run([sys.executable, str(BENCH / "y.py")])\n', True, {"y.py"}, "a subprocess"),
]:
    found = gates.runs(text, names, python)
    check(f"{what} -> {sorted(expected) or 'nothing'}", found == expected, f"got {sorted(found)}")


print()
print("== the self-host gates' shard deal: every gate in exactly one shard")


def job_block(text, job_id):
    """The lines of one job of the workflow, from its header to the next job's."""
    lines = text.splitlines()
    start = lines.index(f"  {job_id}:")
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^  [A-Za-z0-9_-]+:\s*$", lines[i])), len(lines))
    return "\n".join(lines[start:end])


def deal_problems(rows, gates, shards):
    """What is wrong with a deal, as *rows* of (shard, weight, gate) say it: a gate in
    no shard or in more than one, a name that is not a gate on disk, a shard out of range."""
    problems = []
    seen = Counter(name for _, _, name in rows)
    problems += [f"{name} is in {seen[name]} shards" for name in gates if seen[name] != 1]
    problems += [f"{name} is not a gate on disk" for name in seen if name not in gates]
    problems += [f"{name} is in shard {shard}, not 1 to {shards}" for shard, _, name in rows
                 if not 1 <= shard <= shards]
    return problems


driver = ROOT / "bench" / "selfhost_gates.sh"
default = re.search(r"^DEFAULT_SHARDS=(\d+)$", driver.read_text(encoding="utf-8"), re.M)
shards = int(default.group(1)) if default else 0
for job in ["selfhost", "selfhost-darwin", "selfhost-windows"]:
    block = job_block(workflow_text, job)
    matrix = re.search(r"^        shard: \[([0-9, ]+)\]$", block, re.M)
    listed = [int(n) for n in matrix.group(1).split(",")] if matrix else []
    run = re.search(r"bash bench/selfhost_gates\.sh --shard \$\{\{ matrix\.shard \}\}/(\d+)", block)
    check(f"{job} runs shard K of N for each shard of its matrix, with N the driver's default",
          shards >= 1 and listed == list(range(1, shards + 1)) and run is not None and int(run.group(1)) == shards,
          f"matrix {listed}, run {run.group(0) if run else 'none'}, driver default {shards}")
    # Lanes: the job says how many gates run at a time and where the other
    # lanes' checkouts go, and a variable can set the count without a commit.
    lanes = re.search(r"^          SELFHOST_LANES: \$\{\{ vars\.(SELFHOST_LANES(?:_DARWIN)?) \|\| '(\d+)' \}\}$", block, re.M)
    check(f"{job} takes its lane count from a repository variable, with a default",
          lanes is not None and int(lanes.group(2)) >= 1
          and lanes.group(1) == ("SELFHOST_LANES_DARWIN" if job == "selfhost-darwin" else "SELFHOST_LANES"),
          f"got {lanes.group(0).strip() if lanes else 'no SELFHOST_LANES line'}")
    check(f"{job} puts the lanes' checkouts under the runner's temporary directory",
          "          SELFHOST_LANE_ROOT: ${{ runner.temp }}/selfhost-lanes\n" in block + "\n",
          "no SELFHOST_LANE_ROOT line under runner.temp")

listing = subprocess.run(["bash", str(driver), "--list", str(shards)], cwd=ROOT,
                         capture_output=True, text=True, encoding="utf-8")
rows = []
for line in listing.stdout.splitlines():
    found = re.match(r"^(\d+) (\d+) (\S+)( unweighted)?$", line)
    if found:
        rows.append((int(found.group(1)), int(found.group(2)), found.group(3)))
on_disk = sorted(p.name[:-3] for p in (ROOT / "bench").iterdir()
                 if p.is_file() and re.match(r"^(selfhost|native)_.*_exercise\.sh$", p.name))
problems = deal_problems(rows, on_disk, shards)
check(f"the deal puts each of the {len(on_disk)} gates in exactly one of {shards} shards",
      listing.returncode == 0 and bool(rows) and not problems,
      "\n".join(problems) or f"exit {listing.returncode}: {listing.stderr.strip()}")
check("a deal that drops one gate is refused", bool(deal_problems(rows[1:], on_disk, shards)),
      "the check accepted a deal with a gate dropped")
check("a deal that puts one gate in two shards is refused", bool(deal_problems(rows + rows[:1], on_disk, shards)),
      "the check accepted a gate in two shards")

# The lanes hold a memory limit. bench/selfhost_gates.memory is each gate's largest process, and what a shard's
# lanes can hold at one moment, the largest gate of each lane, is within SELFHOST_LANE_MEMORY_MB.
memory_file = ROOT / "bench" / "selfhost_gates.memory"
memory_rows = [line.split() for line in memory_file.read_text(encoding="utf-8").splitlines()
               if line.split() and not line.startswith("#")] if memory_file.is_file() else []
memory = {row[0]: int(row[1]) for row in memory_rows if len(row) == 2 and re.fullmatch(r"[1-9]\d*", row[1])}
check("bench/selfhost_gates.memory gives gates on disk a whole number of MB, one row a gate",
      bool(memory_rows) and len(memory) == len(memory_rows) and all(gate in on_disk for gate in memory),
      "\n".join(" ".join(row) for row in memory_rows if len(row) != 2 or row[0] not in on_disk
                or not re.fullmatch(r"[1-9]\d*", row[1])) or f"{len(memory_rows)} rows, {len(memory)} gates")
largest_row = max(memory.values(), default=0)
limit_line = re.search(r"^DEFAULT_LANE_MEMORY=(\d+)$", driver.read_text(encoding="utf-8"), re.M)
lane_limit = int(limit_line.group(1)) if limit_line else 0
check("the lanes' memory limit is DEFAULT_LANE_MEMORY unless SELFHOST_LANE_MEMORY_MB sets one",
      lane_limit > 0 and 'LANE_MEMORY="${SELFHOST_LANE_MEMORY_MB:-$DEFAULT_LANE_MEMORY}"' in driver.read_text(encoding="utf-8"),
      "bench/selfhost_gates.sh does not set LANE_MEMORY that way")


def is_large(gate, peaks, unmeasured, limit):
    """Whether *gate* and the largest measured peak exceed *limit* together."""
    return peaks.get(gate, unmeasured) + unmeasured > limit


def deal_uneven(rows, shards, peaks, unmeasured, limit):
    """What is uneven in a deal, as *rows* of (shard, weight, gate) say it. The large gates are dealt first,
    each to the shard with the least weight of them so far, so no two shards differ in that weight by more
    than the heaviest large gate. The rest then go by all the weight so far, so no two shards differ in
    weight by more than the heaviest gate."""
    uneven = []
    for what, chosen in (("large gates", [row for row in rows if is_large(row[2], peaks, unmeasured, limit)]),
                         ("gates", rows)):
        load = [sum(weight for shard, weight, _ in chosen if shard == k) for k in range(1, shards + 1)]
        heaviest = max((weight for _, weight, _ in chosen), default=0)
        if max(load) - min(load) > heaviest:
            uneven.append(f"the {what}: shard {load.index(max(load)) + 1} holds {max(load)} s and shard "
                          f"{load.index(min(load)) + 1} holds {min(load)} s, more than the heaviest of them apart ({heaviest} s)")
    return uneven


check("the large-gate check counts 4 beside 7 under a limit of 10",
      is_large("b", {"a": 7, "b": 4, "c": 3}, 7, 10)
      and not is_large("c", {"a": 7, "b": 4, "c": 3}, 7, 10)
      and not is_large("a", {}, 0, 10)
      and bool(deal_uneven([(1, 100, "a"), (2, 90, "c"), (2, 80, "b"), (3, 95, "x")],
                           3, {"a": 7, "b": 4, "c": 7, "x": 1}, 7, 10))
      and not deal_uneven([(1, 100, "a"), (2, 90, "c"), (3, 80, "b"), (3, 95, "x")],
                          3, {"a": 7, "b": 4, "c": 7, "x": 1}, 7, 10),
      "the checker missed a gate that cannot fit beside the largest gate")

# Run the real shell dealer against a small gate set. The middle-sized gate
# fits beside itself but not beside the largest one, and its shard changes
# when it is dealt in the large phase. No fixture gate is executed.
with tempfile.TemporaryDirectory() as temp:
    fixture_bench = Path(temp) / "bench"
    fixture_bench.mkdir()
    fixture_driver = fixture_bench / "selfhost_gates.sh"
    fixture_driver.write_bytes(driver.read_bytes())
    fixture_gates = [("a", 100, 7204), ("c", 90, 7204), ("b", 80, 5555), ("x", 95, 1000)]
    for name, _, _ in fixture_gates:
        (fixture_bench / f"selfhost_{name}_exercise.sh").touch()
    (fixture_bench / "selfhost_gates.weights").write_text(
        "".join(f"selfhost_{name}_exercise {weight}\n" for name, weight, _ in fixture_gates), encoding="utf-8")
    fixture_memory = fixture_bench / "selfhost_gates.memory"
    fixture_memory.write_text(
        "".join(f"selfhost_{name}_exercise {peak}\n" for name, _, peak in fixture_gates), encoding="utf-8")
    fixture_env = {k: v for k, v in os.environ.items() if k != "SELFHOST_LANE_MEMORY_MB"}
    fixture_env["SELFHOST_LANES"] = "1"

    def fixture_listing():
        return subprocess.run(["bash", str(fixture_driver), "--list", "3"], cwd=temp,
                              capture_output=True, text=True, encoding="utf-8", env=fixture_env)

    def fixture_shards(result):
        found = [re.fullmatch(r"(\d+) \d+ selfhost_(\w+)_exercise", line)
                 for line in result.stdout.splitlines()]
        return {m.group(2): int(m.group(1)) for m in found if m}

    fixture = fixture_listing()
    check("the shell dealer spreads 5,555 MB beside a 7,204 MB largest gate before smaller gates",
          fixture.returncode == 0 and fixture_shards(fixture) == {"a": 1, "c": 2, "b": 3, "x": 3}
          and "# shard 3 of 3: 2 of 4 gates, 175 s by the weights, 80 s of it large gates" in fixture.stdout,
          fixture.stdout + fixture.stderr)
    fixture_memory.unlink()
    fixture = fixture_listing()
    check("the shell dealer treats every gate as small without a memory file",
          fixture.returncode == 0 and fixture_shards(fixture) == {"a": 1, "x": 2, "c": 3, "b": 3}
          and "# shard 3 of 3: 2 of 4 gates, 170 s by the weights, 0 s of it large gates" in fixture.stdout,
          fixture.stdout + fixture.stderr)


check("the deal's evenness check sees every large gate in one shard, and passes them spread",
      bool(deal_uneven([(1, 9, "a"), (1, 9, "b"), (2, 9, "c"), (2, 9, "d")], 2, {"a": 7, "b": 7, "c": 1, "d": 1}, 7, 10))
      and not deal_uneven([(1, 9, "a"), (2, 9, "b"), (1, 9, "c"), (2, 9, "d")], 2, {"a": 7, "b": 7, "c": 1, "d": 1}, 7, 10)
      and bool(deal_uneven([(1, 9, "a"), (1, 9, "c"), (1, 9, "d"), (2, 9, "b")], 2, {"a": 7, "b": 7, "c": 1, "d": 1}, 7, 10)),
      "the check that holds the deal to its two rounds does not tell those apart")
uneven = deal_uneven(rows, shards, memory, largest_row, lane_limit)
large_gates = [gate for _, _, gate in rows if is_large(gate, memory, largest_row, lane_limit)]
check(f"the deal spreads its {len(large_gates)} large gates over the shards first, and then the rest by weight",
      bool(large_gates) and not uneven, "\n".join(uneven) or "no gate is large by bench/selfhost_gates.memory")


def lanes_uneven(rows, weights, lanes, limit, peaks, unmeasured):
    """The shards of *rows*, (shard, lane, gate), whose heaviest lane holds more than the lane deal allows.
    The gates that must be in lane 1 are placed first and every other gate then goes to the lightest lane,
    so the heaviest lane holds at most what lane 1 must, or an even share of the shard and the heaviest
    free gate's place in it."""
    uneven = []
    for shard in sorted({row[0] for row in rows}):
        held_here = [(lane, gate) for s, lane, gate in rows if s == shard]
        top = max(peaks.get(gate, unmeasured) for _, gate in held_here)
        must = [gate for _, gate in held_here if top + (lanes - 1) * peaks.get(gate, unmeasured) > limit]
        free = [gate for _, gate in held_here if gate not in must]
        held = sum(weights[gate] for gate in must)
        allowed = max(held, (sum(weights[gate] for _, gate in held_here)
                             + (lanes - 1) * max((weights[gate] for gate in free), default=0)) / lanes)
        heaviest = max(sum(weights[gate] for lane, gate in held_here if lane == k) for k in range(1, lanes + 1))
        if heaviest > allowed:
            uneven.append(f"shard {shard}: its heaviest lane holds {heaviest} s, and the deal allows {allowed:.0f}")
    return uneven


check("the lanes' evenness check sees a free gate piled on the lane that holds the large ones, and passes it beside them",
      bool(lanes_uneven([(1, 1, "a"), (1, 1, "b"), (1, 2, "c")], {"a": 9, "b": 9, "c": 1}, 2, 10, {"a": 7, "b": 1, "c": 1}, 7))
      and not lanes_uneven([(1, 1, "a"), (1, 2, "b"), (1, 2, "c")], {"a": 9, "b": 9, "c": 1}, 2, 10, {"a": 7, "b": 1, "c": 1}, 7),
      "the check that holds the lane deal to its order does not tell those apart")


def over_limit(rows, lanes, limit, peaks, unmeasured):
    """The shards of *rows*, (shard, lane, gate), whose lanes can hold more than *limit* MB at one moment by
    *peaks*: the largest gate of each lane together. A gate with no peak counts as *unmeasured*."""
    over = []
    for shard in sorted({row[0] for row in rows}):
        tops = [max((peaks.get(gate, unmeasured) for s, lane, gate in rows if s == shard and lane == k),
                    default=0) for k in range(1, lanes + 1)]
        if sum(tops) > limit:
            over.append(f"shard {shard}: {' + '.join(map(str, tops))} = {sum(tops)} MB, over {limit}")
    return over


check("the limit's check sees two gates that do not fit in two lanes of one shard, and passes two that do",
      bool(over_limit([(1, 1, "a"), (1, 2, "b")], 2, 10, {"a": 6, "b": 5}, 9))
      and not over_limit([(1, 1, "a"), (1, 2, "b")], 2, 10, {"a": 5, "b": 5}, 9)
      and bool(over_limit([(1, 1, "a"), (1, 2, "b")], 2, 10, {"a": 2}, 9))
      and not over_limit([(1, 1, "a"), (2, 2, "b")], 2, 10, {"a": 6, "b": 5}, 9),
      "the check that holds the lanes to the limit does not tell those apart")
for lanes in (2, 3):
    laned = subprocess.run(["bash", str(driver), "--list", str(shards)], cwd=ROOT,
                           capture_output=True, text=True, encoding="utf-8",
                           env={**{k: v for k, v in os.environ.items() if k != "SELFHOST_LANE_MEMORY_MB"},
                                "SELFHOST_LANES": str(lanes)})
    lane_rows, stated = [], []
    for line in laned.stdout.splitlines():
        found = re.fullmatch(r"(\d+)/(\d+) (\d+) (\S+)( unmeasured)?", line)
        if found:
            lane_rows.append((int(found.group(1)), int(found.group(2)), found.group(4)))
            stated.append((found.group(4), int(found.group(3))))
    named = Counter(row[2] for row in lane_rows)
    problems = [f"{gate} is in {named[gate]} lanes, not one" for gate in on_disk if named[gate] != 1]
    problems += [f"{gate} is not a gate on disk" for gate in named if gate not in on_disk]
    problems += [f"{gate} is in lane {lane}, not 1 to {lanes}" for _, lane, gate in lane_rows if not 1 <= lane <= lanes]
    problems += [f"{gate}: listed at {mb} MB, and its row says {memory.get(gate, largest_row)}"
                 for gate, mb in stated if mb != memory.get(gate, largest_row)]
    problems += over_limit(lane_rows, lanes, lane_limit, memory, largest_row)
    problems += lanes_uneven(lane_rows, {gate: weight for _, weight, gate in rows}, lanes, lane_limit, memory, largest_row)
    check(f"with {lanes} lanes every gate is in one lane, and a shard's lanes hold at most {lane_limit} MB at one moment",
          laned.returncode == 0 and lane_limit > 0 and bool(lane_rows) and not problems,
          "\n".join(problems[:8]) or f"exit {laned.returncode}: {laned.stderr.strip()}")
for args, named in [(["--shard", "5/4"], "--shard 5/4"), (["--shard", "x"], "--shard x"), (["--frob"], "'--frob'")]:
    refused = subprocess.run(["bash", str(driver), *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    check(f"bash bench/selfhost_gates.sh {' '.join(args)} is refused by name, with exit 2",
          refused.returncode == 2 and named in refused.stderr, refused.stdout + refused.stderr)
for value in ("0", "x", "1.5"):
    refused = subprocess.run(["bash", str(driver), "--shard", f"1/{shards}"], cwd=ROOT, capture_output=True, text=True,
                             encoding="utf-8", env={**os.environ, "SELFHOST_LANES": value})
    check(f"SELFHOST_LANES={value} is refused by name, with exit 2",
          refused.returncode == 2 and f"SELFHOST_LANES={value}" in refused.stderr, refused.stdout + refused.stderr)
for value in ("x", "1.5", "-1"):
    refused = subprocess.run(["bash", str(driver), "--list"], cwd=ROOT, capture_output=True, text=True,
                             encoding="utf-8", env={**os.environ, "SELFHOST_LANE_MEMORY_MB": value})
    check(f"SELFHOST_LANE_MEMORY_MB={value} is refused by name, with exit 2",
          refused.returncode == 2 and f"SELFHOST_LANE_MEMORY_MB={value}" in refused.stderr, refused.stdout + refused.stderr)

print()
print("== where darwin and Windows prove their mutations")

every_job = {name for name in actual_jobs if name not in planner.NOT_PLANNED}
nested_files = planner.nested_texts()
LINUX = planner.PROVING_HOST
DARWIN, WINDOWS = "darwin-arm64", "windows-x86_64"
both_defer = {DARWIN: LINUX, WINDOWS: LINUX}
nobody_defers = {DARWIN: "", WINDOWS: ""}
PORT_FILE = "src/compiler/semantic/main_visitor.iyi"
WORKFLOW_FILE = ".github/workflows/iyi.yml"


def proofs(files, event="pull_request", ci_changes=None, every_proof=False, selected=None):
    """Where each host proves, the gates that prove on every host and the plan's sentences, for a change
    to *files* on this tree. Every job is selected unless *selected* says otherwise."""
    return planner.proof_plan(actual_jobs, event, files, bench_files, every_job if selected is None else selected,
                              ci_changes, every_proof, nested_files)


def leaving(defer):
    """The hosts that leave proofs to Linux, in words."""
    return " and ".join(host for host in (DARWIN, WINDOWS) if defer[host]) or "no host"


check("the hosts that leave proofs are darwin and Windows, and the jobs the plan names are jobs of the workflow",
      set(planner.DEFERRING_HOSTS) == {DARWIN, WINDOWS}
      and all(job in actual_jobs for _, host_jobs in planner.DEFERRING_HOSTS.values() for job in host_jobs)
      and planner.PROOF_JOBS - {"header"} <= set(actual_jobs),
      f"{planner.DEFERRING_HOSTS} {sorted(planner.PROOF_JOBS)}")

defer, gates, notes = proofs([PORT_FILE])
check("a change to the compiler written in iyi leaves both hosts' proofs to Linux, and no gate proves on every host",
      defer == both_defer and gates == [] and len(notes) == 2, f"{defer} {gates} {notes}")
defer, gates, notes = proofs([PORT_FILE], event="workflow_dispatch")
check("a dispatched branch leaves them as a pull request does", defer == both_defer and gates == [], f"{defer} {notes}")
for what, event, files in [
    ("a push", "push", []),
    ("the nightly run", "schedule", []),
    ("a dispatched run of the default branch", "workflow_dispatch", []),
    ("a dispatched branch whose files cannot be listed", "workflow_dispatch", None),
    ("a pull request whose files cannot be listed", "pull_request", None),
]:
    defer, gates, notes = proofs(files, event=event)
    check(f"{what} proves every mutation on every host",
          defer == nobody_defers and gates == [] and len(notes) == 1, f"{defer} {notes}")
defer, gates, notes = proofs([PORT_FILE], every_proof=True)
check("a run asked for every proof on every host leaves none",
      defer == nobody_defers and len(notes) == 1, f"{defer} {notes}")
defer, gates, notes = proofs([PORT_FILE], selected={"docs", "build", "selfhost"})
check("a plan without the darwin and Windows shards plans no proofs",
      defer == nobody_defers and notes == [], f"{defer} {notes}")

# What runs, lists and checks the proofs, and what decides this plan.
check("the proofs' own machinery is the helper, the host-only list, the ledger check and the planner, all on disk",
      planner.PROOF_MACHINERY == {"bench/lib/mutation.sh", "bench/selfhost_gates.hostproofs",
                                  "bench/proof_ledger.py", "scripts/ci_plan.py"}
      and all((ROOT / path).is_file() for path in planner.PROOF_MACHINERY), str(sorted(planner.PROOF_MACHINERY)))
for path in sorted(planner.PROOF_MACHINERY):
    defer, gates, notes = proofs([PORT_FILE, path])
    check(f"a change to {path} makes every host prove everything",
          defer == nobody_defers and gates == [] and len(notes) == 1 and path in notes[0], f"{defer} {notes}")

# The workflow: what the proofs left to Linux rest on, and each host's own jobs.
for what, changes, expected in [
    ("whose base cannot be read", None, nobody_defers),
    ("above its jobs", {"header", "docs"}, nobody_defers),
    ("in `plan`", {"plan"}, nobody_defers),
    ("in the job that checks the ledgers", {"selfhost-proofs"}, nobody_defers),
    ("in jobs of neither host", {"docs", "selfhost", "windows-std"}, both_defer),
    ("in the darwin shards", {"selfhost-darwin"}, {DARWIN: "", WINDOWS: LINUX}),
    ("in the darwin build", {"darwin-build"}, {DARWIN: "", WINDOWS: LINUX}),
    ("in the Windows shards", {"selfhost-windows"}, {DARWIN: LINUX, WINDOWS: ""}),
    ("in both hosts' shards", {"selfhost-darwin", "selfhost-windows"}, nobody_defers),
]:
    defer, gates, notes = proofs([WORKFLOW_FILE, PORT_FILE], ci_changes=changes)
    check(f"after a workflow change {what}, {leaving(expected)} leaves proofs to Linux",
          defer == expected, f"{leaving(defer)} does: {notes}")

# Source one host alone builds for or runs, by the platform its path names.
for path, expected in [
    ("src/compiler/native/link/macho_exe.iyi", {DARWIN: "", WINDOWS: LINUX}),
    ("src/compiler/iyi/codegen/abi/aarch64.cr", {DARWIN: "", WINDOWS: LINUX}),
    ("src/compiler/native/link/pe_exe.iyi", {DARWIN: LINUX, WINDOWS: ""}),
    ("src/compiler/native/obj/coff.iyi", {DARWIN: LINUX, WINDOWS: ""}),
    ("src/compiler/native/amd64/abi.iyi", {DARWIN: LINUX, WINDOWS: ""}),
    ("src/crystal/system/win32/addrinfo.cr", {DARWIN: LINUX, WINDOWS: ""}),
    ("src/lib_c/x86_64-darwin/c/arpa/inet.cr", nobody_defers),
    ("src/compiler/native/link/elf_exe.iyi", both_defer),
    ("doc/windows_and_darwin.md", both_defer),
]:
    defer, gates, notes = proofs([path])
    check(f"after a change to {path}, {leaving(expected)} leaves proofs to Linux",
          defer == expected and gates == [], f"{leaving(defer)} does: {notes}")

# A bench file a gate reads: that gate proves everything on every host.
all_gates = {name[:-len(".sh")] for name in planner.gate_scripts(bench_files)}
check("the gates the plan knows are the gates on disk and the gates the driver deals",
      all_gates == set(on_disk) == {name for _, _, name in rows},
      f"{len(all_gates)} planned, {len(on_disk)} on disk, {len(rows)} dealt")
defer, gates, notes = proofs(["bench/selfhost_bodies_3_exercise.sh"])
check("a changed gate proves everything on every host, and no other gate does",
      defer == both_defer and gates == ["selfhost_bodies_3_exercise"], f"{defer} {gates}")
_, library_gates, _ = proofs(["bench/lib/selfhost_bodies.sh"])
_, floor_gates, _ = proofs(["bench/selfhost_bodies.floor"])
check("a floor that only a sourced library names is read by the gates that source the library, and by no other",
      floor_gates == library_gates and "selfhost_bodies_1_exercise" in floor_gates
      and len(floor_gates) < len(all_gates), f"the floor: {floor_gates}\nthe library: {library_gates}")
_, gates, _ = proofs(["bench/native_source_gaps.windows-x86_64.ceiling"])
check("a ceiling named with the host in a variable is read by the gate that writes that name",
      gates == ["native_source_exercise"], str(gates))
_, gates, _ = proofs(["bench/lib/host.sh"])
check("the host library is read by every gate", set(gates) == all_gates, f"{len(gates)} of {len(all_gates)} gates")
defer, gates, notes = proofs(["bench/selfhost_gates.weights", "bench/selfhost_gates.memory", "bench/selfhost_gates.known"])
check("the driver's tables are read by no gate, and a change to them leaves the proofs where they were",
      defer == both_defer and gates == [], f"{defer} {gates} {notes}")
defer, gates, notes = proofs(["bench/std_tls_exercise.sh", "bench/ci_plan_exercise.py", "bench/a_note_of_the_exercise.md"])
check("a module exercise, a check a job runs and a document are read by no gate",
      defer == both_defer and gates == [], f"{defer} {gates} {notes}")

# The shapes of reading, on a bench directory of the exercise's own.
proof_jobs = {
    "selfhost-darwin": {"text": "run: bash bench/selfhost_gates.sh", "needs": []},
    "tools": {"text": "run: python3 bench/tool.py", "needs": []},
}
proof_bench = {
    "selfhost_gates.sh": 'WEIGHTS="$REPO/bench/selfhost_gates.weights"\n'
                         'for gate in "$REPO"/bench/selfhost_*_exercise.sh "$REPO"/bench/native_*_exercise.sh; do\n'
                         '  bash "$gate"\ndone\n',
    "selfhost_gates.weights": "selfhost_one_exercise 1\n",
    "selfhost_one_exercise.sh": '. "$REPO/bench/lib/shared.sh"\n"$COMPILER" "$REPO/bench/selfhost_one_probe.iyi"\n',
    "selfhost_two_exercise.sh": 'cmp "$WORK/gaps" "$REPO/bench/two_gaps.$HOST_ID.ceiling"\n'
                                'cat "$REPO/bench/gone/x.txt"\n',
    "native_three_exercise.sh": 'for f in "$REPO"/bench/fixtures/three_*.ir; do check "$f"; done\n',
    "selfhost_one_probe.iyi": "puts 1\n",
    "shared.floor": "1\n",
    "base.pins": "x\n",
    "two_gaps.linux-x86_64.ceiling": "0\n",
    "notes.txt": "nothing names this\n",
    "tool.py": "print(1)\n",
}
proof_nested = {
    "lib/shared.sh": 'FLOOR="$REPO/bench/shared.floor"\n. "$REPO/bench/lib/base.sh"\n',
    "lib/base.sh": 'PINS="$REPO/bench/base.pins"\n',
    "fixtures/three_a.ir": "",
    "fixtures/four_a.ir": "",
}
reads = planner.GateReads(proof_jobs, proof_bench, proof_nested)
for path, expected, what in [
    ("bench/native_three_exercise.sh", {"native_three_exercise"}, "a gate reads its own script"),
    ("bench/selfhost_one_probe.iyi", {"selfhost_one_exercise"}, "a gate reads the program it compiles"),
    ("bench/lib/shared.sh", {"selfhost_one_exercise"}, "a gate reads the library it sources"),
    ("bench/lib/base.sh", {"selfhost_one_exercise"}, "and the library that library sources"),
    ("bench/shared.floor", {"selfhost_one_exercise"}, "a floor only a library names is read by the gate that sources it"),
    ("bench/base.pins", {"selfhost_one_exercise"}, "and so is a list only the second library names"),
    ("bench/two_gaps.linux-x86_64.ceiling", {"selfhost_two_exercise"},
     "a name written with a variable in it is read by the gate that writes it"),
    ("bench/fixtures/three_a.ir", {"native_three_exercise"}, "a fixture is read by the gate whose glob matches it"),
    ("bench/selfhost_gates.weights", set(), "a table only the driver names is read by no gate"),
    ("bench/tool.py", set(), "a script only a job's step names is read by no gate"),
    ("bench/gone.sh", set(), "a file that is not here is read by no gate"),
    ("bench/notes.txt", None, "a file here that nothing names has no reader the plan can name"),
    ("bench/fixtures/four_a.ir", None, "and neither has a fixture no glob matches"),
]:
    found = reads.reading(path)
    check(f"{what}: {path}", found == expected, f"got {found}")
check("a file that is gone, whose name a script still uses as a directory, is asked about without a crash",
      planner.Reach(proof_jobs, proof_bench).running_jobs("bench/gone") == set())
proof_shards = {"selfhost-darwin", "selfhost-windows"}
defer, gates, notes = planner.proof_plan(proof_jobs, "pull_request", ["bench/selfhost_one_probe.iyi", "bench/notes.txt"],
                                         proof_bench, proof_shards, None, False, proof_nested)
check("a changed file with no reader the plan can name makes every host prove everything",
      defer == nobody_defers and gates == [] and len(notes) == 1 and "bench/notes.txt" in notes[0], f"{defer} {notes}")
defer, gates, notes = planner.proof_plan(proof_jobs, "pull_request", ["bench/shared.floor", "bench/tool.py", "bench/gone.sh"],
                                         proof_bench, proof_shards, None, False, proof_nested)
check("and without one, the gates that read a changed file prove on every host and the rest leave theirs",
      defer == both_defer and gates == ["selfhost_one_exercise"], f"{defer} {gates} {notes}")

# The workflow hands the plan to the shards, and the driver hands it to the gates.
plan_block = job_block(workflow_text, "plan")
for host, (output, host_jobs) in sorted(planner.DEFERRING_HOSTS.items()):
    block = job_block(workflow_text, host_jobs[0])
    check(f"`plan` hands on {output}, and {host_jobs[0]} runs its gates under it and under the gates that prove here",
          f"      {output}: ${{{{ steps.plan.outputs.{output} }}}}\n" in plan_block
          and f"          MUTATION_DEFER_TO: ${{{{ needs.plan.outputs.{output} }}}}\n" in block
          and "          MUTATION_PROVE_HERE: ${{ needs.plan.outputs.mutation_prove_here }}\n" in block
          and "plan" in actual_jobs[host_jobs[0]]["needs"])
check("`plan` hands on the gates that prove on every host",
      "      mutation_prove_here: ${{ steps.plan.outputs.mutation_prove_here }}\n" in plan_block)
check("a dispatch can ask for every proof on every host, and the plan step is told its answer",
      re.search(r"^      every_proof_on_every_host:\n        description: .*\n        type: boolean\n        default: false$",
                workflow_text, re.M) is not None
      and "          EVERY_PROOF_ON_EVERY_HOST: ${{ inputs.every_proof_on_every_host }}\n" in plan_block)
for job in ("selfhost", "selfhost-linux-arm64"):
    check(f"{job} leaves no proof to another host",
          "MUTATION_DEFER_TO" not in planner.code(job_block(workflow_text, job)))
check("the Linux shards are the host the others leave proofs to, and the ledger check waits for all three hosts",
      f"      SELFHOST_HOST: {LINUX}\n" in job_block(workflow_text, "selfhost")
      and {"selfhost", "selfhost-darwin", "selfhost-windows"} <= set(actual_jobs["selfhost-proofs"]["needs"]),
      str(actual_jobs["selfhost-proofs"]["needs"]))

# The driver, on three gates that only say what it handed them. `native_b_exercise` is not named below, and is the
# end of a name that is: a driver that matched part of a name would take it for named.
with tempfile.TemporaryDirectory() as temp:
    tree = Path(temp)
    (tree / "bench" / "lib").mkdir(parents=True)
    (tree / "bench" / "selfhost_gates.sh").write_bytes(driver.read_bytes())
    (tree / "bench" / "lib" / "host.sh").write_bytes((ROOT / "bench" / "lib" / "host.sh").read_bytes())
    for name in ("selfhost_a_exercise", "selfhost_native_b_exercise", "native_b_exercise"):
        (tree / "bench" / f"{name}.sh").write_text(
            f'echo "handed to {name}: defer=[${{MUTATION_DEFER_TO:-}}] ledger=[${{MUTATION_LEDGER:+set}}]"\n',
            encoding="utf-8")
    git = ["git", "-C", temp, "-c", "user.name=exercise", "-c", "user.email=exercise@example.invalid",
           "-c", "commit.gpgsign=false"]
    made = [subprocess.run([*git, *command], capture_output=True, text=True, encoding="utf-8")
            for command in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "a commit for the driver to name"])]
    handed_env = {k: v for k, v in os.environ.items()
                  if k not in ("CI", "GITHUB_ACTIONS", "GITHUB_SHA", "SELFHOST_HOST", "SELFHOST_GATE_LOGS",
                               "SELFHOST_GATE_PEAKS", "SELFHOST_SOURCE_SHA", "MUTATION_DEFER_TO",
                               "MUTATION_PROVE_HERE", "MUTATION_GATE", "MUTATION_LEDGER", "MUTATION_SKIP")}
    handed_env["SELFHOST_LANES"] = "1"

    def handed(**variables):
        """What each gate was handed, how often the driver said a gate proves here, and the run."""
        ran = subprocess.run(["bash", str(tree / "bench" / "selfhost_gates.sh")], cwd=temp, capture_output=True,
                             text=True, encoding="utf-8", env={**handed_env, **variables})
        saw = dict(re.findall(r"^handed to (\w+): defer=\[(.*?)\] ledger=\[set\]$", ran.stdout, re.M))
        return saw, ran.stdout.count("proofs: every proof here"), ran

    saw, said, ran = handed(MUTATION_DEFER_TO="another-host",
                            MUTATION_PROVE_HERE="selfhost_a_exercise selfhost_native_b_exercise")
    check("the driver runs a gate named in MUTATION_PROVE_HERE with no proof left elsewhere, says so, "
          "and leaves the other gate as it was",
          all(step.returncode == 0 for step in made) and ran.returncode == 0 and said == 2
          and saw == {"selfhost_a_exercise": "", "selfhost_native_b_exercise": "", "native_b_exercise": "another-host"},
          f"{saw}, said {said} times, exit {ran.returncode}\n{ran.stdout[-1500:]}{ran.stderr[-1500:]}"
          + "".join(step.stderr for step in made))
    saw, said, ran = handed(MUTATION_DEFER_TO="another-host")
    check("with no gate named, every gate leaves its proofs",
          ran.returncode == 0 and len(saw) == 3 and set(saw.values()) == {"another-host"} and said == 0,
          f"{saw}, said {said} times, exit {ran.returncode}")
    saw, said, ran = handed(MUTATION_PROVE_HERE="selfhost_a_exercise")
    check("and with no host to leave them to, naming a gate changes nothing",
          ran.returncode == 0 and len(saw) == 3 and set(saw.values()) == {""} and said == 0,
          f"{saw}, said {said} times, exit {ran.returncode}")


# The planner's command line writes the plan where the workflow reads it.
def plan_outputs(*arguments, **variables):
    """What the planner's command line writes to $GITHUB_OUTPUT, and what it prints."""
    with tempfile.TemporaryDirectory() as scratch_output:
        output = Path(scratch_output) / "output"
        env = {k: v for k, v in os.environ.items()
               if k not in ("GITHUB_EVENT_PATH", "GITHUB_TOKEN", "GITHUB_REPOSITORY", "GITHUB_STEP_SUMMARY",
                            "GITHUB_SHA", "EVERY_PROOF_ON_EVERY_HOST")}
        env.update(variables, GITHUB_OUTPUT=str(output))
        ran = subprocess.run([sys.executable, str(PLANNER), *arguments], cwd=ROOT, capture_output=True,
                             text=True, encoding="utf-8", env=env)
        lines = output.read_text(encoding="utf-8").splitlines() if output.is_file() else []
        return dict(line.split("=", 1) for line in lines if "=" in line), ran.stdout + ran.stderr


def wrote_plan(wrote, darwin, windows, here=""):
    """Whether the outputs say where each host proves and which gates prove on every host."""
    return ("jobs" in wrote and wrote.get("mutation_defer_darwin") == darwin
            and wrote.get("mutation_defer_windows") == windows and wrote.get("mutation_prove_here") == here)


wrote, said = plan_outputs("--event", "pull_request", "--files", PORT_FILE)
check("for a change to the compiler the plan writes both hosts' proofs left to Linux, and no gate",
      wrote_plan(wrote, LINUX, LINUX), f"{wrote}\n{said}")
wrote, said = plan_outputs("--event", "pull_request", "--files", PORT_FILE, "bench/selfhost_bodies_3_exercise.sh")
check("for a change to a gate it writes that gate as proving on every host",
      wrote_plan(wrote, LINUX, LINUX, "selfhost_bodies_3_exercise"), f"{wrote}\n{said}")
wrote, said = plan_outputs("--event", "push", "--ref", "refs/heads/master")
check("for a push it writes that no host leaves a proof", wrote_plan(wrote, "", ""), f"{wrote}\n{said}")
wrote, said = plan_outputs("--event", "workflow_dispatch")
check("for a dispatch that cannot ask what its branch changed it writes that no host leaves a proof",
      wrote_plan(wrote, "", "") and "more files than can be read" in said, f"{wrote}\n{said}")
wrote, said = plan_outputs("--event", "workflow_dispatch", "--files", PORT_FILE)
check("for a dispatched branch's files it writes both hosts' proofs left to Linux",
      wrote_plan(wrote, LINUX, LINUX), f"{wrote}\n{said}")
wrote, said = plan_outputs("--event", "workflow_dispatch", "--files", PORT_FILE, EVERY_PROOF_ON_EVERY_HOST="true")
check("unless the dispatch asked for every proof on every host", wrote_plan(wrote, "", ""), f"{wrote}\n{said}")
wrote, said = plan_outputs("--event", "pull_request", "--files", PORT_FILE, EVERY_PROOF_ON_EVERY_HOST="")
check("and a pull request, which has no answer to that question, asks for nothing",
      wrote_plan(wrote, LINUX, LINUX), f"{wrote}\n{said}")
with tempfile.TemporaryDirectory() as temp:
    for what, old, new, darwin, windows in [
        ("the same workflow", "", "", LINUX, LINUX),
        ("another schedule", '    - cron: "17 2 * * *"\n', '    - cron: "18 2 * * *"\n', "", ""),
        ("another `plan`", '    name: "Which jobs this run answers for"\n',
         '    name: "Which jobs this run answered for"\n', "", ""),
        ("another ledger check", "run: python3 bench/proof_ledger.py --require ",
         "run: python3 bench/proof_ledger.py --as-it-was ", "", ""),
        ("other darwin shards", "          MUTATION_DEFER_TO: ${{ needs.plan.outputs.mutation_defer_darwin }}\n", "", "", LINUX),
        ("other Windows shards", "          MUTATION_DEFER_TO: ${{ needs.plan.outputs.mutation_defer_windows }}\n", "", LINUX, ""),
    ]:
        base = Path(temp) / "base.yml"
        base.write_text(workflow_text.replace(old, new, 1) if old else workflow_text, encoding="utf-8")
        wrote, said = plan_outputs("--event", "pull_request", "--files", WORKFLOW_FILE, PORT_FILE,
                                   "--base-workflow", str(base))
        check(f"against a base with {what}, the plan writes {leaving({DARWIN: darwin, WINDOWS: windows})} "
              f"leaving proofs to Linux",
              (not old or old in workflow_text) and wrote_plan(wrote, darwin, windows), f"{wrote}\n{said}")

print()
if failures:
    print(f"ci_plan exercise: {len(failures)} check(s) failed")
    sys.exit(1)
print("ci_plan exercise: every check held")
