#!/usr/bin/env python3
"""`scripts/ci_plan.py` picks the jobs that run what a pull request changed.

    python3 bench/ci_plan_exercise.py [path/to/ci_plan.py]

The planner decides what a pull request is tested by, and it was tested by
nothing. It credited a gate to a job because the gate's name sat in a
comment, so a pull request that changed only `bench/std_tls_exercise.sh`
ran `windows-std-platforms` - which never runs it - and passed. And it did
not see a gate another script runs: 483 of the 590 files under bench/ were
run by no job it knew of, so a change to a module exercise ran none of them.

Four parts. The first runs the planner as CI does, on this tree, and names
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
"""
import ast
import contextlib
import copy
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import http.client
import http.server
import urllib.error
import urllib.parse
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

# These rows hold the selection contract at the planner's command line.
fast_jobs = set(planner.FAST)
selfhost_jobs = set(planner.SELFHOST)
selfhost_plan = selfhost_jobs | {"build", "darwin-build", "docs"}
for label, files, expected in [
    ("A1: an iyi compiler source", ["src/compiler/semantic/main_visitor.iyi"], selfhost_plan | {"format"}),
    ("A2: the native IR runtime", ["src/compiler/native/rt/builtins.ir"], selfhost_plan),
    ("A3: a self-host gate", ["bench/selfhost_parser_exercise.sh"], selfhost_plan),
    ("A4: the self-host weights", ["bench/selfhost_gates.weights"], selfhost_plan),
    ("A5: a native fixture", ["bench/fixtures/native_cg/narrow_signext.ir"], selfhost_plan),
    ("A6: the host helper", ["bench/lib/host.sh"], selfhost_plan),
    ("A7: an iyi test", ["test/language/x_test.iyi"], {"build", "docs", "format"}),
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
    expected = fast_jobs | driver_jobs
    check(f"std {module}: a module selects its exercise's jobs and the fast tier",
          selected == expected, f"{reason}: got {sorted(selected)}, expected {sorted(expected)}; {driver_reason}")
reason, selected = planned("src/std/list.iyi")
check("std list: a module without its own driver selects only the fast tier",
      not (ROOT / "bench" / "std_list_exercise.sh").is_file() and selected == fast_jobs,
      f"{reason}: {sorted(selected)}")

reason, selected = planned("src/iyi/string.iyi")
check("A8: a prelude source selects the fast tier and no self-host jobs",
      fast_jobs <= selected and not selected & selfhost_jobs, f"{reason}: {sorted(selected)}")
reason, selected = planned("src/compiler/x.iyi", "src/compiler/iyi/parser.cr")
check("A9: mixed port and hosted compiler changes select both tiers",
      fast_jobs | selfhost_jobs <= selected, f"{reason}: {sorted(selected)}")
reason, selected = planned("scripts/ci_plan.py", base=ROOT / ".github" / "workflows" / "iyi.yml")
check("A10: a planner change selects the fast tier and self-host gates",
      fast_jobs | selfhost_jobs <= selected, f"{reason}: {sorted(selected)}")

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


def fast_port_violations(jobs, bench, sources, make_text=None, readers=None):
    """Find unlisted readers of the port or iyi's own tests."""
    reach = planner.Reach(jobs, bench)
    fast = ((set(planner.FAST) - {"docs", "format"}) if readers is None
            else (set(jobs) - set(readers) - planner.NOT_PLANNED)) & set(jobs)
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


def documentation_violations(jobs, bench, paths):
    # Python docstrings name related scripts but do not execute them. Strip
    # those before walking the same caller graph the planner uses.
    cleaned = {}
    for name, text in bench.items():
        if name.endswith(".py"):
            try:
                parsed = ast.parse(text)
                lines = text.splitlines(keepends=True)
                for node in ast.walk(parsed):
                    if (isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                            and node.body and isinstance(node.body[0], ast.Expr)
                            and isinstance(node.body[0].value, ast.Constant)
                            and isinstance(node.body[0].value.value, str)):
                        doc = node.body[0]
                        lines[doc.lineno - 1:doc.end_lineno] = ["\n"] * (doc.end_lineno - doc.lineno + 1)
                text = "".join(lines)
            except SyntaxError:
                pass
        cleaned[name] = text
    if not paths:
        return []
    reach = planner.Reach(jobs, cleaned)
    pattern = re.compile(r"(?<![A-Za-z0-9_./-])(?:"
                         + "|".join(re.escape(path) for path in sorted(paths, key=len, reverse=True))
                         + r")(?![A-Za-z0-9_./-])")
    cache = {}
    violations = []
    for job, steps in reach.jobs.items():
        if job == "docs":
            continue
        texts = [(f"steps:{job}", steps)]
        texts += [(name, reach.scripts[name]) for name in script_paths(reach, job) if name in reach.scripts]
        for name, text in texts:
            if name not in cache:
                if name == "selfhost_formatter_exercise.sh":
                    # This path is passed to the planner, not read from disk.
                    text = "\n".join(line for line in text.splitlines() if line.strip() != 'outside = "README.md"')
                cache[name] = set(pattern.findall(text))
            for path in cache[name]:
                if job != "vscode" or not path.startswith("editors/vscode/"):
                    violations.append(f"{path}: {job}, {name}")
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


all_port = fast_port_violations(actual_jobs, real_bench, (), readers=planner.PORT_READERS)
check("every job outside the declared port readers avoids the port and its tests", not all_port, "\n".join(all_port))
tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode("utf-8").split("\0")
doc_paths = [path for path in tracked if path and planner.is_doc(path)
             and not path.startswith(("src/", "bench/")) and path not in planner.UNCLASSIFIED_DOCS]
doc_reads = documentation_violations(actual_jobs, real_bench, doc_paths)
check("classified documentation is not read by other jobs or their scripts", not doc_reads, "\n".join(doc_reads))
check("the documentation guard detects a direct non-docs reader",
      bool(documentation_violations(probe_jobs("cat README.md"), {}, ["README.md"])))
check("the documentation guard detects a non-docs reader through a script",
      bool(documentation_violations(probe_jobs("bash bench/reader.sh"), {"reader.sh": "cat README.md\n"},
                                    ["README.md"])))
check("the port guard detects a non-fast unlisted reader",
      bool(fast_port_violations(probe_jobs("./bin/iyi build src/compiler/x.iyi"), {}, (),
                                readers=planner.PORT_READERS)))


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
      actual_jobs["selfhost-windows"]["needs"] == ["plan", "selfhost-ir-oracle"],
      str(actual_jobs["selfhost-windows"]["needs"]))
for selected in ("selfhost", "selfhost-windows", "selfhost-linux-arm64"):
    closed = planner.close_over_needs(actual_jobs, {selected})
    check(f"selecting {selected} keeps the Linux shards and their oracle",
          {"selfhost", "selfhost-ir-oracle"} <= closed, str(sorted(closed)))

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
record_release = re.search(r"^          CI_DARWIN_RUNNER: (.+)$", plan_text, re.M)
record_debug = re.search(r"^          CI_DARWIN_DEBUG_RUNNER: (.+)$", plan_text, re.M)
check("recorded darwin runner choices use the actual job output expressions",
      bool(record_release and record_debug and release_runner and debug_runner
           and record_release.group(1) == release_runner.group(1)
           and record_debug.group(1) == debug_runner.group(1)))
check("recorded lane counts use the same repository variables and defaults as the gates",
      "CI_SELFHOST_LANES: ${{ vars.SELFHOST_LANES || '2' }}" in plan_text
      and "CI_SELFHOST_LANES_DARWIN: ${{ vars.SELFHOST_LANES_DARWIN || '1' }}" in plan_text)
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
verdict_python = result_command.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
producer_assignment = next(node for node in ast.parse(verdict_python).body
                           if isinstance(node, ast.Assign)
                           and any(isinstance(target, ast.Name) and target.id == "producers" for target in node.targets))
verdict_producers = ast.literal_eval(producer_assignment.value)
workflow_producers = planner.producer_map(actual_jobs)
check("the planner and verdict producer map match the workflow's actual needs",
      verdict_producers == workflow_producers, (verdict_producers, workflow_producers))


def empty_lookup(baseline):
    return {"units": {unit: {"reason": "no-pass"} for unit in planner.proof_units(set(baseline))},
            "requests": 0, "stop_reason": "history-exhausted"}


def result_test(composed, statuses=None, remove=()):
    outputs = {key: json.dumps(composed[key]) for key in
               ("baseline_jobs", "jobs", *planner.SHARD_OUTPUTS.values(), "verdict")}
    results = {name: {"result": "skipped"} for name in actual_jobs["result"]["needs"] if name != "plan"}
    for name in composed["jobs"]:
        results[name] = {"result": "success"}
    results["plan"] = {"result": "success", "outputs": outputs}
    for name, state in (statuses or {}).items():
        results[name]["result"] = state
    for name in remove:
        results.pop(name, None)
    return subprocess.run(["bash", "-c", result_command], cwd=ROOT, capture_output=True, text=True,
                          env={**os.environ, "RESULTS": json.dumps(results)})


normal = planner.compose_passes({"docs"}, actual_jobs, empty_lookup({"docs"}), "shadow")
for what, composed, statuses, remove, passes in [
    ("selected success permits unselected skips", normal, {}, (), True),
    ("a selected skip blocks the result", normal, {"docs": "skipped"}, (), False),
    ("a missing selected job blocks the result", normal, {}, ("docs",), False),
    ("a skipped plan blocks the result", normal, {"plan": "skipped"}, (), False),
    ("an intentionally empty plan can pass",
     planner.compose_passes(set(), actual_jobs, empty_lookup(set()), "shadow"), {}, (), True),
    ("an unselected failed need blocks the result", normal, {"build": "failure"}, (), False),
    ("an unselected cancelled need blocks the result", normal, {"build": "cancelled"}, (), False),
]:
    ran = result_test(composed, statuses, remove)
    check(what, (ran.returncode == 0) == passes, ran.stdout + ran.stderr)

credit = {"unit": "docs", "run_id": 123, "attempt": 1, "head_sha": "a" * 40, "merge_sha": "b" * 40}
omitted = copy.deepcopy(normal)
omitted["jobs"] = []
omitted["verdict"]["mode"] = "on"
ran = result_test(omitted)
check("missing unit coverage blocks the result", ran.returncode != 0, ran.stdout + ran.stderr)
omitted["verdict"]["carried"] = [credit, credit]
ran = result_test(omitted)
check("a duplicate carried unit blocks the result", ran.returncode != 0, ran.stdout + ran.stderr)
omitted["verdict"]["carried"] = [credit]
ran = result_test(omitted, {"docs": "success"})
check("a carried atomic job that also ran blocks the result", ran.returncode != 0, ran.stdout + ran.stderr)
overlap = copy.deepcopy(normal)
overlap["verdict"].update(mode="on", carried=[credit])
ran = result_test(overlap)
check("a carried unit also scheduled blocks the result", ran.returncode != 0, ran.stdout + ran.stderr)

producer = planner.compose_passes({"build", "format"}, actual_jobs, empty_lookup({"build", "format"}), "shadow")
producer["jobs"].remove("build")
producer["verdict"].update(mode="on", carried=[{**credit, "unit": "build"}])
ran = result_test(producer)
check("a missing same-run artifact producer blocks the result", ran.returncode != 0, ran.stdout + ran.stderr)
host = planner.compose_passes({"build", "selfhost"}, actual_jobs, empty_lookup({"build", "selfhost"}), "shadow")
ran = result_test(host, {"selfhost": "skipped"})
check("a skipped active matrix host blocks the result", ran.returncode != 0, ran.stdout + ran.stderr)
host["selfhost_shards"] = []
ran = result_test(host)
check("a nonempty host with an empty array blocks the result", ran.returncode != 0, ran.stdout + ran.stderr)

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
    matrix = f"        shard: ${{{{ fromJSON(needs.plan.outputs.{planner.SHARD_OUTPUTS[job]}) }}}}"
    run = re.search(r"bash bench/selfhost_gates\.sh --shard \$\{\{ matrix\.shard \}\}/(\d+)", block)
    check(f"{job} takes its shard array from the plan and runs K of the driver's N",
          shards == 9 and matrix in block.splitlines() and run is not None and int(run.group(1)) == shards,
          f"matrix {matrix}, run {run.group(0) if run else 'none'}, driver default {shards}")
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

print("== remembered passes, using captured jobs and a temporary Git graph")
captured = json.loads((ROOT / "bench" / "ci_plan_cases" / "history.json").read_text(encoding="utf-8"))
old_id, middle_id, recent_id = "47647896404", "47661457265", "47777583704"
repository_id = captured["runs"][middle_id]["repository"]["id"]
head_repository_id = captured["runs"][middle_id]["head_repository"]["id"]
head_ref = captured["runs"][middle_id]["head_branch"]
pass_config = {"darwin_runner": '"macos-15"', "darwin_debug_runner": '"macos-15"',
               "selfhost_lanes": "2", "selfhost_lanes_darwin": "1"}
pass_baseline = planner.close_over_needs(actual_jobs, {"selfhost", "selfhost-darwin"})


class FixtureGit:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                        GIT_AUTHOR_NAME="fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                        GIT_COMMITTER_NAME="fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
                        GIT_AUTHOR_DATE="2026-12-01T00:00:00Z", GIT_COMMITTER_DATE="2026-12-01T00:00:00Z")
        self.merges, self.trees, self.checked_out = {}, {}, None
        self.run("init", "-q")

    def run(self, *args, data=None):
        command = ["git", "-C", str(self.directory), *args]
        return subprocess.run(command, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=self.env, check=True).stdout.decode("ascii").strip()

    def commit(self, parent, changes):
        self.checked_out = None
        if parent:
            self.run("read-tree", f"{parent}^{{tree}}")
        for path, content in changes.items():
            if content is None:
                self.run("update-index", "--force-remove", "--", path)
            else:
                blob = self.run("hash-object", "-w", "--stdin", data=content.encode())
                self.run("update-index", "--add", "--cacheinfo", f"100644,{blob},{path}")
        tree = self.run("write-tree")
        args = ["commit-tree", tree]
        if parent:
            args += ["-p", parent]
        return self.run(*args, "-m", "fixture")

    def merge(self, base, head):
        if (base, head) not in self.merges:
            tree = self.run("merge-tree", "--write-tree", base, head)
            commit = self.run("commit-tree", tree, "-p", base, "-p", head, "-m", "fixture merge")
            self.merges[base, head], self.trees[commit] = commit, tree
        return self.merges[base, head]

    def checkout(self, commit):
        if self.checked_out != commit:
            self.run("update-ref", "HEAD", commit)
            self.run("read-tree", "--reset", "-u", commit)
            self.checked_out = commit

    def tree(self, commit):
        if commit not in self.trees:
            self.trees[commit] = self.run("rev-parse", f"{commit}^{{tree}}")
        return self.trees[commit]


class FakeHistory:
    """The recorded pages with synthetic heads and injected v1 log records."""

    def __init__(self, git, base, heads, current_head, current_merge, included=(middle_id,)):
        self.git, self.base, self.heads = git, base, heads
        self.current_head, self.current_merge = current_head, current_merge
        self.included = list(included)
        self.runs = copy.deepcopy(captured["runs"])
        self.pages = copy.deepcopy(captured["jobs"])
        self.logs = {}
        self.faults = {}
        self.headers = {"X-RateLimit-Remaining": "900"}
        self.urls = []
        self.current = copy.deepcopy(self.runs["47876116532"])
        self.current.update(id=999999, run_number=9999, run_attempt=1, event="pull_request",
                            status="in_progress", created_at="2026-12-07T12:00:00Z",
                            head_branch=head_ref, head_sha=current_head,
                            repository={"id": repository_id}, head_repository={"id": head_repository_id})
        self.context = {"repository": "iyilang/iyi", "repository_id": repository_id,
                        "workflow_path": planner.PASS_PATH, "event_name": "pull_request",
                        "ref": "refs/pull/309/merge", "sha": current_merge,
                        "run_id": self.current["id"], "run_number": self.current["run_number"], "run_attempt": 1}
        self.event = {"action": "synchronize", "number": 309, "before": heads[recent_id],
                      "after": current_head, "repository": {"id": repository_id, "full_name": "iyilang/iyi"},
                      "pull_request": {"number": 309,
                                       "base": {"ref": "master", "sha": base, "repo": {"id": repository_id}},
                                       "head": {"sha": current_head, "ref": head_ref,
                                                "repo": {"id": head_repository_id}}}}
        for rid, head in heads.items():
            run = self.runs[rid]
            run.update(head_sha=head, head_branch=head_ref, repository={"id": repository_id},
                       head_repository={"id": head_repository_id})
            for page in self.pages[rid]:
                for row in page["jobs"]:
                    row["head_sha"] = head
            source_merge = git.merge(base, head)
            record = {"repository_id": repository_id, "workflow_path": planner.PASS_PATH,
                      "run_id": int(rid), "run_attempt": 1, "event": "pull_request", "pr_number": 309,
                      "merge_ref": "refs/pull/309/merge", "head_repository_id": head_repository_id,
                      "head_ref": head_ref, "base_ref": "master", "base_sha": base, "head_sha": head,
                      "merge_sha": source_merge, "tree_sha": git.tree(source_merge), **pass_config}
            historical = "\n".join(captured["log_lines"][rid])
            self.logs[rid] = (historical + "\n2026-12-07T09:00:00.0000000Z "
                              + planner.encode_pass_record(record) + "\n").encode()

    def plan_row(self, rid):
        title = planner.job_title("plan", actual_jobs)
        return next(row for page in self.pages[rid] for row in page["jobs"] if row["name"] == title)

    def job(self, rid, job_id):
        return next(row for page in self.pages[rid] for row in page["jobs"] if row["id"] == job_id)

    def record(self, rid):
        return planner.parse_pass_record(self.logs[rid])

    def set_record(self, rid, record):
        self.logs[rid] = (planner.encode_pass_record(record) + "\n").encode()

    def skipped_recent(self):
        # GitHub's captured matrix template is skipped; this row and the
        # completed run status are injected to represent a carry in the middle.
        template = next(row for page in captured["jobs"]["47648600709"] for row in page["jobs"]
                        if "${{ matrix.shard }}" in row["name"] and row["conclusion"] == "skipped")
        template = copy.deepcopy(template)
        template.update(id=199999, run_id=int(recent_id), run_attempt=1, head_sha=self.heads[recent_id],
                        name=planner.job_title("selfhost", actual_jobs))
        self.pages[recent_id] = [{"total_count": 2, "jobs": [self.plan_row(recent_id), template]}]
        self.runs[recent_id]["status"] = "completed"
        self.runs[recent_id]["conclusion"] = "cancelled"

    def get(self, url, timeout, limit):
        self.urls.append(url)
        parsed = urllib.parse.urlsplit(url)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        fault = next((value for key, value in self.faults.items() if key in url), None)
        if isinstance(fault, int):
            raise urllib.error.HTTPError(url, fault, "fixture", {}, None)
        if fault == "timeout":
            raise TimeoutError("fixture")
        if path.endswith(f"/runs/{self.current['id']}"):
            data = self.current
        elif "/workflows/" in path and path.endswith("/runs"):
            runs = [self.runs[rid] for rid in self.included]
            data = {"total_count": len(runs), "workflow_runs": runs}
        elif "/attempts/1/jobs" in path or (path.endswith("/jobs") and query.get("filter") == ["all"]):
            rid = path.split("/runs/")[1].split("/")[0]
            page = int(query.get("page", ["1"])[0]) - 1
            data = self.pages[rid][page]
        elif "/jobs/" in path and path.endswith("/logs"):
            job_id = int(path.split("/jobs/")[1].split("/")[0])
            rid = next(rid for rid in self.heads if self.plan_row(rid)["id"] == job_id)
            return self.logs[rid], self.headers
        else:
            raise AssertionError(f"unexpected fixture URL {url}")
        return json.dumps(data, separators=(",", ":")).encode(), self.headers

    def lookup(self, baseline=pass_baseline, remaining=900, **kwargs):
        self.git.checkout(self.current_merge)
        return planner.remembered_passes(baseline, actual_jobs, real_bench, self.event, self.context,
                                         pass_config, self, remaining, directory=self.git.directory, **kwargs)


with tempfile.TemporaryDirectory() as directory:
    git = FixtureGit(directory)
    base = git.commit(None, {".github/workflows/iyi.yml": "trusted workflow\n",
                             "scripts/ci_plan.py": "trusted planner\n", "README.md": "base\n",
                             ".gitattributes": "*.sh text eol=lf\n",
                             "bench/selfhost_gates.sh": "dealer\n",
                             "bench/selfhost_gates.weights": "native_link_exercise 100\n",
                             "bench/selfhost_gates.memory": "native_link_exercise 100\n",
                             "bench/native_link_exercise.sh": "gate\n"})
    head0 = git.commit(base, {"one.md": "old\n"})
    head1 = git.commit(head0, {"two.md": "middle\n"})
    head2 = git.commit(head1, {"three.md": "recent\n"})
    head3 = git.commit(head2, {"four.md": "current\n"})
    heads = {old_id: head0, middle_id: head1, recent_id: head2}
    merge = git.merge(base, head3)

    def fixture(included=(middle_id,)):
        return FakeHistory(git, base, heads, head3, merge, included)

    def delta_fixture(path):
        changed = git.commit(head2, {path: "changed input\n"})
        changed_merge = git.merge(base, changed)
        fake = fixture()
        fake.current_head, fake.current_merge = changed, changed_merge
        fake.context["sha"] = changed_merge
        fake.event["before"], fake.event["after"] = head2, changed
        fake.event["pull_request"]["head"]["sha"] = changed
        fake.current["head_sha"] = changed
        return fake

    all_jobs = set(actual_jobs) - planner.NOT_PLANNED
    def changed_reach(path):
        if hasattr(planner, "remembered_reach"):
            return planner.remembered_reach(actual_jobs, real_bench, [path])
        return planner.plan(actual_jobs, "pull_request", "refs/pull/309/merge", [path], real_bench)[0]

    for path in ("Makefile.win", "src/std/string.iyi", ".gitattributes", "test/.gitattributes",
                 "src/compiler/PIPELINE.md", "new-input"):
        check(f"input classification: {path} invalidates every unit", changed_reach(path) == all_jobs,
              sorted(all_jobs - changed_reach(path)))
    floor = changed_reach("bench/dependency_floor.sh")
    check("input classification: a floor reruns its readers only",
          floor == {"darwin", "docs", "samples-surfaces", "windows-native"}, sorted(floor))
    check("input classification: README reruns only docs", changed_reach("README.md") == {"docs"},
          sorted(changed_reach("README.md")))
    port = changed_reach("src/compiler/parser.iyi")
    check("input classification: port readers run while unrelated fast jobs carry",
          set(planner.SELFHOST) | {"docs", "format", "windows-gates"} <= port
          and not port & (set(planner.FAST) - {"docs", "format"}), sorted(port))
    check("input classification: markdown under test reaches the port readers",
          changed_reach("test/notes.md") == port, sorted(changed_reach("test/notes.md")))
    producer = changed_reach("bench/concurrency_exercise.iyi")
    check("input classification: a changed producer reruns all of its consumers",
          {"cross-objects", "cross-run", "windows-probe", "windows-collector", "windows-runtime",
           "wasi-run"} <= producer, sorted(producer))
    out = delta_fixture("Makefile.win").lookup(baseline={"selfhost-windows"})
    check("a Makefile.win delta reruns all nine Windows legs",
          all("reason" in row for row in out["units"].values()), out)
    out = delta_fixture("src/std/string.iyi").lookup(baseline=pass_baseline)
    check("a src/std delta carries no previous unit",
          all("reason" in row for row in out["units"].values()), out)
    out = delta_fixture(".gitattributes").lookup(baseline=pass_baseline)
    check("a root .gitattributes change rejects the historical anchor",
          all("reason" in row for row in out["units"].values()) and out["stop_reason"] == "protected-change", out)
    out = delta_fixture("nested/.gitattributes").lookup(baseline=pass_baseline)
    check("a nested .gitattributes change rejects the historical anchor",
          all("reason" in row for row in out["units"].values()) and out["stop_reason"] == "protected-change", out)
    out = delta_fixture("src/compiler/PIPELINE.md").lookup(baseline=pass_baseline)
    check("a compiler documentation delta carries no previous unit",
          all("reason" in row for row in out["units"].values()), out)
    for path, label in (("bench/dependency_floor.sh", "floor"), ("README.md", "README")):
        out = delta_fixture(path).lookup(baseline=pass_baseline | {"docs"})
        check(f"a {label} delta reruns its docs reader and carries an unaffected Linux leg",
              "reason" in out["units"]["docs"]
              and out["units"]["selfhost[5/9]"].get("run_id") == int(middle_id), out)
    out = delta_fixture("src/compiler/parser.iyi").lookup(baseline=pass_baseline | {"iyi"})
    check("a port delta reruns self-host legs while preserving an unaffected fast pass",
          "reason" in out["units"]["selfhost[5/9]"]
          and out["units"]["build"].get("run_id") == int(middle_id), out)

    def newer_attempt(status, conclusion, rerun=False):
        fake = fixture((recent_id, middle_id))
        plan_row = fake.plan_row(recent_id)
        row = copy.deepcopy(fake.job(recent_id, 146489420260))
        row.update(status=status, conclusion=conclusion)
        rows = [plan_row, row]
        if rerun:
            second = copy.deepcopy(row)
            second.update(id=199998, run_attempt=2, status="completed", conclusion="success")
            rows.append(second)
        fake.pages[recent_id] = [{"total_count": len(rows), "jobs": rows}]
        fake.runs[recent_id].update(status="completed" if rerun else "in_progress",
                                    run_attempt=2 if rerun else 1)
        return fake.lookup(baseline={"selfhost"})

    for label, status, conclusion, rerun, blocked in [
        ("a later successful rerun cannot erase the earlier failure", "completed", "failure", True, True),
        ("an in-progress newer run's failed leg blocks an older pass", "completed", "failure", False, True),
        ("an in-progress newer run's running leg permits an older pass", "in_progress", None, False, False),
    ]:
        out = newer_attempt(status, conclusion, rerun)
        row = out["units"]["selfhost[5/9]"]
        check(label, row.get("reason") == "newer-failure" if blocked else row.get("run_id") == int(middle_id), row)

    served = []

    class BrokenHistoryHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            served.append(self.path)
            slow = self.path == "/slow"
            self.send_response(200)
            self.send_header("X-RateLimit-Remaining", "900")
            self.send_header("Content-Length" if slow else "Transfer-Encoding", "20" if slow else "chunked")
            self.end_headers()
            try:
                if slow:
                    for _ in range(20):
                        self.wfile.write(b"x")
                        self.wfile.flush()
                        time.sleep(0.08)
                else:
                    self.wfile.write(b'A\r\n{"jobs":')
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BrokenHistoryHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for kind in ("truncated", "slow"):
            fake = fixture()
            fixture_get = fake.get
            transport = planner.PassTransport("fixture-token")
            url = f"http://127.0.0.1:{server.server_port}/{kind}"
            def broken_get(target, timeout, limit):
                if f"/runs/{middle_id}/" in target and "/jobs" in target:
                    return transport.get(url, timeout, limit)
                return fixture_get(target, timeout, limit)
            fake.get = broken_get
            start = time.monotonic()
            try:
                out = fake.lookup(deadline_seconds=0.5)
                elapsed = time.monotonic() - start
                baseline = all("reason" in row for row in out["units"].values())
                for mode in ("shadow", "on"):
                    composed = planner.compose_passes(pass_baseline, actual_jobs, out, mode)
                    baseline &= set(composed["jobs"]) == pass_baseline and result_test(composed).returncode == 0
                ok = (f"/{kind}" in served and baseline
                      and (kind != "slow" or (out["stop_reason"] == "deadline" and elapsed < 1.2)))
                detail = (out["stop_reason"], round(elapsed, 3), served)
            except Exception as error:
                ok, detail = False, repr(error)
            check(f"{kind} history body leaves a passing baseline plan within the deadline", ok, detail)
    finally:
        server.shutdown()
        server.server_close()

    fake = fixture()
    out = fake.lookup()
    leg5, leg3, darwin8 = (out["units"][name] for name in
                           ("selfhost[5/9]", "selfhost[3/9]", "selfhost-darwin[8/9]"))
    check("a successful Linux leg in a cancelled run keeps its original evidence",
          leg5.get("run_id") == int(middle_id) and leg5.get("head_sha") == head1
          and leg5["jobs"][0]["id"] == 146178145447 and out["requests"] == 5, out)
    check("a newer failure forces its leg to run", leg3.get("reason") == "newer-failure"
          and leg3.get("run_id") == int(middle_id), leg3)
    check("a cancelled Darwin leg never earns a pass", "reason" in darwin8, darwin8)
    check("the 101-job source reads both captured pages",
          any("page=2" in url for url in fake.urls) and out["requests"] == 5, fake.urls)
    check("every unit is accounted for without changing baseline selection",
          set(out["units"]) == planner.proof_units(pass_baseline), out["units"])

    # Synthetic credits isolate scheduling from the historical run's outcomes.
    scheduling_baseline = planner.close_over_needs(actual_jobs, {
        "selfhost-windows", "selfhost-darwin", "selfhost-linux-arm64"})
    evidence = {**leg5, "jobs": []}
    synthetic = {"units": {unit: copy.deepcopy(evidence) for unit in planner.proof_units(scheduling_baseline)},
                 "requests": 5, "stop_reason": "fixture"}
    synthetic["units"]["selfhost[5/9]"] = leg5
    synthetic["units"]["selfhost-windows[3/9]"] = {"reason": "fixture-fresh"}
    synthetic["units"]["selfhost-linux-arm64"] = {"reason": "fixture-fresh"}
    shadow = planner.compose_passes(scheduling_baseline, actual_jobs, synthetic, "shadow", git.tree(merge), git.directory)
    enabled = planner.compose_passes(scheduling_baseline, actual_jobs, synthetic, "on", git.tree(merge), git.directory)
    check("shadow and on calculate the same credits before scheduling",
          shadow["verdict"]["would_carry"] == enabled["verdict"]["carried"]
          and not shadow["verdict"]["carried"] and not enabled["verdict"]["would_carry"])
    check("shadow preserves every baseline job and all three complete matrices",
          set(shadow["jobs"]) == scheduling_baseline
          and all(shadow[output] == list(range(1, 10)) for output in planner.SHARD_OUTPUTS.values()), shadow)
    check("enabled scheduling keeps the ELF owner and distinct partial host arrays",
          enabled["selfhost_shards"] == [5] and enabled["selfhost_windows_shards"] == [3]
          and enabled["selfhost_darwin_shards"] == [] and "selfhost-darwin" not in enabled["jobs"]
          and enabled["verdict"]["elf_owner"] == 5, enabled)
    check("a fresh Windows leg and ELF consumer reinstate their current-run producers",
          {"selfhost-ir-oracle", "build", "selfhost-linux-arm64"} <= set(enabled["jobs"])
          and enabled["verdict"]["reasons"]["selfhost[5/9]"] == "required-by:selfhost-linux-arm64", enabled)
    for label, composed in (("shadow", shadow), ("enabled", enabled)):
        ran = result_test(composed)
        check(f"the real result body accepts the {label} partition", ran.returncode == 0, ran.stdout + ran.stderr)
    overlap = copy.deepcopy(enabled)
    overlap["selfhost_shards"].append(6)
    ran = result_test(overlap)
    check("a carried shard scheduled again blocks the real result", ran.returncode != 0, ran.stdout + ran.stderr)
    covered = copy.deepcopy(synthetic)
    covered["units"]["selfhost-linux-arm64"] = copy.deepcopy(evidence)
    covered_plan = planner.compose_passes(scheduling_baseline, actual_jobs, covered, "on",
                                         git.tree(merge), git.directory)
    check("credited Linux shards cover a fresh Windows leg without forcing Linux execution",
          covered_plan["selfhost_shards"] == [] and "selfhost" not in covered_plan["jobs"]
          and "selfhost-ir-oracle" in covered_plan["jobs"], covered_plan)
    ran = result_test(covered_plan)
    check("the real result accepts a credited Linux companion", ran.returncode == 0, ran.stdout + ran.stderr)
    sample_baseline = planner.close_over_needs(actual_jobs, {"samples"})
    sample_lookup = {"units": {unit: copy.deepcopy(evidence) for unit in planner.proof_units(sample_baseline)},
                     "requests": 0, "stop_reason": "fixture"}
    sample_lookup["units"]["samples"] = {"reason": "fixture-fresh"}
    sample_plan = planner.compose_passes(sample_baseline, actual_jobs, sample_lookup, "on")
    check("the other sample half may be covered by a credit",
          "samples" in sample_plan["jobs"] and "samples-surfaces" not in sample_plan["jobs"]
          and any(row["unit"] == "samples-surfaces" for row in sample_plan["verdict"]["carried"]), sample_plan)
    ran = result_test(sample_plan)
    check("the real result accepts the credited sample half", ran.returncode == 0, ran.stdout + ran.stderr)
    ambiguous = copy.deepcopy(synthetic)
    ambiguous["units"]["selfhost[6/9]"] = leg5
    ambiguous_plan = planner.compose_passes(scheduling_baseline, actual_jobs, ambiguous, "on",
                                            git.tree(merge), git.directory)
    check("ambiguous ELF owners force all Linux shards",
          ambiguous_plan["verdict"]["elf_owner"] is None
          and ambiguous_plan["selfhost_shards"] == list(range(1, 10)), ambiguous_plan)
    changed_deal = git.commit(head3, {"bench/selfhost_gates.weights": "native_link_exercise 101\n"})
    changed_tree = git.tree(git.merge(base, changed_deal))
    conservative = planner.compose_passes(scheduling_baseline, actual_jobs, synthetic, "on",
                                           changed_tree, git.directory)
    check("a changed dealer input forces every Linux shard for the ELF consumer",
          conservative["verdict"]["elf_owner"] is None
          and conservative["selfhost_shards"] == list(range(1, 10)), conservative)
    new_gate = git.commit(head3, {"bench/native_added_exercise.sh": "gate\n"})
    membership = planner.compose_passes(scheduling_baseline, actual_jobs, synthetic, "on",
                                        git.tree(git.merge(base, new_gate)), git.directory)
    check("changed gate membership forces every Linux shard",
          membership["verdict"]["elf_owner"] is None
          and membership["selfhost_shards"] == list(range(1, 10)), membership)
    timed_out = planner.compose_passes(scheduling_baseline, actual_jobs, synthetic, "on",
                                       git.tree(merge), git.directory, planner.time.monotonic() - 1)
    check("an expired owner-check deadline forces every Linux shard",
          timed_out["verdict"]["elf_owner"] is None
          and timed_out["selfhost_shards"] == list(range(1, 10)), timed_out)

    fake = fixture()
    fake.git.checkout(merge)
    event_path = git.directory / "event.json"
    event_path.write_text(json.dumps(fake.event), encoding="utf-8")
    output_path, summary_path = git.directory / "outputs.txt", git.directory / "summary.txt"
    environment = {
        "GITHUB_EVENT_PATH": str(event_path), "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_REPOSITORY": "iyilang/iyi", "GITHUB_REPOSITORY_ID": str(repository_id),
        "GITHUB_WORKFLOW_REF": "iyilang/iyi/.github/workflows/iyi.yml@refs/pull/309/merge",
        "GITHUB_REF": "refs/pull/309/merge", "GITHUB_SHA": merge, "GITHUB_RUN_ID": "999999",
        "GITHUB_RUN_NUMBER": "9999", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_TOKEN": "fixture-token",
        "GITHUB_OUTPUT": str(output_path), "GITHUB_STEP_SUMMARY": str(summary_path),
        "CI_DARWIN_RUNNER": pass_config["darwin_runner"], "CI_DARWIN_DEBUG_RUNNER": pass_config["darwin_debug_runner"],
        "CI_SELFHOST_LANES": pass_config["selfhost_lanes"],
        "CI_SELFHOST_LANES_DARWIN": pass_config["selfhost_lanes_darwin"],
    }
    saved_environment = {key: os.environ.get(key) for key in (*environment, "CI_REMEMBERED_PASSES")}
    saved_argv = sys.argv
    saved_functions = (planner.pass_record, planner.PassTransport, planner.pull_request_files, planner.remembered_passes)
    record_fn, _, _, lookup_fn = saved_functions

    def fixture_files(event_path, token, repository, quota):
        quota["remaining"] = 900
        return ["src/compiler/fixture.iyi"]

    def fixture_record(event, context, config, directory=ROOT, deadline=None):
        return record_fn(event, context, config, git.directory, deadline)

    planner.pass_record = fixture_record
    planner.PassTransport = lambda token: fake
    planner.pull_request_files = fixture_files
    planner.remembered_passes = lambda *args: lookup_fn(*args, directory=git.directory)
    os.environ.update(environment)
    sys.argv = [str(PLANNER), "--event", "pull_request"]
    outcomes = {}
    try:
        for flag in ("off", "on"):
            os.environ["CI_REMEMBERED_PASSES"] = flag
            output_path.write_text("", encoding="utf-8")
            summary_path.write_text("", encoding="utf-8")
            text, errors = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(text), contextlib.redirect_stderr(errors):
                planner.main()
            entries = dict(line.split("=", 1) for line in output_path.read_text(encoding="utf-8").splitlines())
            outcomes[flag] = ({key: json.loads(entries[key]) for key in
                               ("baseline_jobs", "jobs", *planner.SHARD_OUTPUTS.values(), "verdict")},
                              text.getvalue(), summary_path.read_text(encoding="utf-8"), errors.getvalue())
        def truncated_files(*args):
            raise http.client.IncompleteRead(b"", 10)
        planner.pull_request_files = truncated_files
        output_path.write_text("", encoding="utf-8")
        text, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(text), contextlib.redirect_stderr(errors):
            planner.main()
        entries = dict(line.split("=", 1) for line in output_path.read_text(encoding="utf-8").splitlines())
        full = {key: json.loads(entries[key]) for key in
                ("baseline_jobs", "jobs", *planner.SHARD_OUTPUTS.values(), "verdict")}
        check("a truncated pull-request file response leaves a passing full plan",
              set(full["jobs"]) == all_jobs and result_test(full).returncode == 0
              and "could not read pull request files" in errors.getvalue(), (full, errors.getvalue()))
    finally:
        planner.pass_record, planner.PassTransport, planner.pull_request_files, planner.remembered_passes = saved_functions
        sys.argv = saved_argv
        for key, value in saved_environment.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    off_output, off_log, off_summary, off_error = outcomes["off"]
    on_output, on_log, on_summary, on_error = outcomes["on"]
    check("the Actions plan records its actual checkout before looking up history",
          planner.parse_pass_record(off_log.encode())["merge_sha"] == merge
          and not off_error and not on_error, (off_log, off_error, on_error))
    check("the same Actions input stays full in shadow and subtracts only in on mode",
          off_output["baseline_jobs"] == on_output["baseline_jobs"] == off_output["jobs"]
          and len(on_output["verdict"]["carried"]) > 0
          and off_output["verdict"]["would_carry"] == on_output["verdict"]["carried"], outcomes)
    check("the plan log and summary show their respective carried lines",
          "would carry over:" in off_log and "would carry over:" in off_summary
          and "carried over:" in on_log and "carried over:" in on_summary)
    for label, composed in (("Actions shadow", off_output), ("Actions on", on_output)):
        ran = result_test(composed)
        check(f"the real result body accepts the {label} outputs", ran.returncode == 0, ran.stdout + ran.stderr)

    check("a Darwin build earns credit on the recorded runner",
          out["units"]["darwin-build"].get("run_id") == int(middle_id), out["units"]["darwin-build"])
    fake = fixture()
    fake.set_record(middle_id, {**fake.record(middle_id), "darwin_runner": '["other-runner"]'})
    out = fake.lookup()
    check("a different Darwin runner prevents its credit",
          "reason" in out["units"]["darwin-build"], out["units"]["darwin-build"])

    fake = fixture()
    atomic = {"stale-rg3", "lsp-positions", "std-siblings"}
    out = fake.lookup(baseline=atomic)
    check("each atomic matrix needs every captured tuple from one source",
          all(out["units"][name].get("run_id") == int(middle_id) for name in atomic)
          and [len(out["units"][name]["jobs"]) for name in ("stale-rg3", "lsp-positions", "std-siblings")] == [8, 5, 4],
          out)
    fake = fixture()
    rg3 = next(row for page in fake.pages[middle_id] for row in page["jobs"] if row["name"].startswith("RG3 "))
    rg3["conclusion"] = "skipped"
    out = fake.lookup(baseline={"stale-rg3"})
    check("one skipped matrix tuple prevents an atomic credit", "reason" in out["units"]["stale-rg3"], out)

    fake = fixture((recent_id, middle_id))
    fake.skipped_recent()
    out = fake.lookup()
    check("a skipped carry resolves to the older real success",
          out["units"]["selfhost[5/9]"].get("run_id") == int(middle_id), out)
    fake.current["created_at"] = "2026-12-13T16:00:00Z"
    out = fake.lookup()
    check("a carry never refreshes the original pass's seven-day age",
          "reason" in out["units"]["selfhost[5/9]"], out)

    fake = fixture((middle_id, old_id))
    old = fake.job(old_id, 146090151814)
    old.update(status="completed", conclusion="success",
               started_at="2026-12-06T13:00:00Z", completed_at="2026-12-06T13:30:00Z")
    for page in fake.pages[old_id]:
        for row in page["jobs"]:
            if "${{ matrix." in row["name"] and not row["steps"]:
                row["conclusion"] = "skipped"
    out = fake.lookup()
    check("a newer failed leg wins over an injected older success",
          out["units"]["selfhost[3/9]"].get("reason") == "newer-failure"
          and out["units"]["selfhost[3/9]"].get("run_id") == int(middle_id), out)

    record = fake.record(middle_id)
    encoded = planner.encode_pass_record(record)
    check("the bounded record round trips with timestamp and ANSI framing",
          planner.parse_pass_record(("\x1b[32m2026-12-07T09:00:00Z " + encoded + "\x1b[0m\n").encode()) == record)
    for label, log in [("duplicate", (encoded + "\n" + encoded).encode()),
                       ("absent", b"no record\n"), ("invalid JSON", b"CI_PASS_SOURCE_V1={\n"),
                       ("duplicate JSON key", b'CI_PASS_SOURCE_V1={"x":1,"x":2}\n'),
                       ("oversize", ("CI_PASS_SOURCE_V1=" + "x" * 2048).encode()),
                       ("invalid UTF-8", b"\xff")]:
        try:
            planner.parse_pass_record(log)
            accepted = True
        except planner.PassError:
            accepted = False
        check(f"record codec rejects {label}", not accepted)

    class FakeLogResponse:
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def read(self, limit):
            if getattr(self, "read_done", False):
                return b""
            self.read_done = True
            return b"fixture log"

    observed = {}

    class FakeOpener:
        def __init__(self, handler):
            self.handler = handler

        def open(self, request, timeout):
            redirected = self.handler.redirect_request(request, None, 302, "found", {},
                                                       "https://storage.example.invalid/log")
            observed["api_token"] = request.has_header("Authorization")
            observed["redirect_token"] = redirected.has_header("Authorization")
            observed["timeout"] = timeout
            self.handler.headers = {"X-RateLimit-Remaining": "900"}
            return FakeLogResponse()

    original_opener = planner.urllib.request.build_opener
    planner.urllib.request.build_opener = lambda handler: FakeOpener(handler)
    try:
        body, headers = planner.PassTransport("fixture-token").get("https://api.github.com/log", 4, 100)
    finally:
        planner.urllib.request.build_opener = original_opener
    check("a signed log redirect never receives the GitHub token",
          observed == {"api_token": True, "redirect_token": False, "timeout": 4}
          and body == b"fixture log" and headers["X-RateLimit-Remaining"] == "900", observed)

    class RedirectBody:
        closed = False

        def close(self):
            self.closed = True

        def read(self):
            raise AssertionError("redirect body must not be drained")

    class RedirectParent:
        called = False

        def open(self, request, timeout):
            self.called = True
            self.timeout = timeout
            self.token = request.has_header("Authorization")
            return "redirected"

    redirect = planner._PassRedirect(time.monotonic() + 1)
    redirect.parent = RedirectParent()
    request = urllib.request.Request("https://api.github.com/log")
    request.add_unredirected_header("Authorization", "Bearer fixture-token")
    body = RedirectBody()
    redirected = redirect.http_error_302(request, body, 302, "found",
                                         {"location": "https://storage.example.invalid/log"})
    check("a redirect spends only remaining time and does not drain or forward credentials",
          redirected == "redirected" and body.closed and 0 < redirect.parent.timeout <= 1
          and not redirect.parent.token)
    expired = planner._PassRedirect(time.monotonic() - 1)
    expired.parent = RedirectParent()
    try:
        expired.http_error_302(request, RedirectBody(), 302, "found",
                               {"location": "https://storage.example.invalid/log"})
        deadline_stopped = False
    except planner.PassFatal as error:
        deadline_stopped = str(error) == "deadline" and not expired.parent.called
    check("an expired redirect deadline stops before the next request", deadline_stopped)

    def refused(label, mutate, expected=None):
        fake = fixture()
        mutate(fake)
        out = fake.lookup()
        unit = out["units"]["selfhost[5/9]"]
        check(label, "reason" in unit and (expected is None or out["stop_reason"] == expected), out)
        return fake, out

    refused("a foreign PR with matching branch and repository cannot supply a pass",
            lambda f: f.set_record(middle_id, {**f.record(middle_id), "pr_number": 310,
                                              "merge_ref": "refs/pull/310/merge"}))
    refused("a foreign repository cannot supply a pass",
            lambda f: f.runs[middle_id].update(repository={"id": repository_id + 1}))
    refused("a foreign head repository cannot supply a pass",
            lambda f: f.runs[middle_id].update(head_repository={"id": head_repository_id + 1}))
    refused("a different workflow ID cannot supply a pass",
            lambda f: f.runs[middle_id].update(workflow_id=f.current["workflow_id"] + 1))
    refused("a different workflow path cannot supply a pass",
            lambda f: f.runs[middle_id].update(path=".github/workflows/other.yml"))
    refused("a different base ref cannot supply a pass",
            lambda f: f.logs.update({middle_id: f.logs[middle_id].replace(b'"base_ref":"master"',
                                                                          b'"base_ref":"other"')}))
    refused("a same-head execution cannot supply a pass",
            lambda f: f.runs[middle_id].update(head_sha=head3))
    refused("a nonancestor head cannot supply a pass",
            lambda f: f.runs[middle_id].update(head_sha=git.commit(base, {"other.md": "other\n"})))
    refused("a source older than seven days cannot supply a pass",
            lambda f: f.runs[middle_id].update(created_at="2026-11-29T12:00:00Z"))
    refused("a rerun attempt cannot supply a pass",
            lambda f: f.runs[middle_id].update(run_attempt=2))
    refused("a success completed after the cutoff cannot supply a pass",
            lambda f: f.job(middle_id, 146178145447).update(completed_at="2026-12-07T12:00:00Z"))
    refused("a changed Linux lane count prevents its credit",
            lambda f: f.set_record(middle_id, {**f.record(middle_id), "selfhost_lanes": "4"}))
    refused("an unknown job name blocks older evidence",
            lambda f: f.pages[middle_id][0]["jobs"][1].update(name="unexpected matrix tuple"),
            "unknown-or-duplicate-job")
    refused("a duplicate job identity blocks older evidence",
            lambda f: f.pages[middle_id][0]["jobs"][1].update(id=f.pages[middle_id][0]["jobs"][0]["id"]),
            "job-identity")
    refused("a missing 101st job page blocks older evidence",
            lambda f: f.faults.update({"page=2": 404}), "http-404")
    refused("a missing plan log blocks older evidence",
            lambda f: f.faults.update({"/logs": 404}), "http-404")
    fake, out = refused("a failed plan job cannot attest its record",
                        lambda f: f.plan_row(middle_id).update(conclusion="failure"), "plan-not-successful")
    check("a failed plan job's log is never fetched", not any("/logs" in url for url in fake.urls), fake.urls)
    refused("a log without a record blocks older evidence",
            lambda f: f.logs.update({middle_id: b"ordinary log only\n"}), "record-count-or-size")
    refused("a malformed plan record blocks older evidence",
            lambda f: f.logs.update({middle_id: b"CI_PASS_SOURCE_V1={\n"}), "record-json")
    refused("a duplicate plan record blocks older evidence",
            lambda f: f.logs.update({middle_id: f.logs[middle_id] + f.logs[middle_id]}), "record-count-or-size")
    refused("a forged source tree cannot supply a pass",
            lambda f: f.set_record(middle_id, {**f.record(middle_id), "tree_sha": "f" * 40}),
            "source-merge-parents")
    refused("a merge with wrong parents cannot supply a pass",
            lambda f: f.set_record(middle_id, {**f.record(middle_id), "merge_sha": merge}),
            "source-merge-parents")
    for fault in (401, 403, 429, "timeout"):
        refused(f"history failure {fault} discards credits",
                lambda f, fault=fault: f.faults.update({"/jobs?filter=all": fault}))
    fake = fixture()
    out = fake.lookup(request_budget=4)
    check("the exact request budget fails wide", out["requests"] == 4
          and out["stop_reason"] == "request-budget"
          and all("reason" in unit for unit in out["units"].values()), out)
    for fault in (403, 429, "timeout", "budget"):
        fake = fixture((recent_id, middle_id))
        plan_row = fake.plan_row(recent_id)
        success = fake.job(recent_id, 146489420260)
        fake.pages[recent_id] = [{"total_count": 2, "jobs": [plan_row, success]}]
        fake.runs[recent_id].update(status="completed", conclusion="cancelled")
        if fault != "budget":
            fake.faults[f"/runs/{middle_id}/jobs?filter=all"] = fault
        out = fake.lookup(request_budget=4 if fault == "budget" else 14)
        check(f"{fault} after a tentative credit discards it",
              all("reason" in unit for unit in out["units"].values())
              and out["units"]["selfhost[5/9]"].get("reason") != "newer-failure", out)
    for remaining in (None, 100):
        fake = fixture()
        out = fake.lookup(remaining=remaining)
        check(f"baseline quota {remaining} spends no history requests",
              out["requests"] == 0 and out["stop_reason"] == "rate-reserve", out)
    fake = fixture()
    fake.headers = {}
    out = fake.lookup()
    check("unknown response quota discards tentative reuse",
          out["stop_reason"] == "rate-unknown" and out["requests"] == 1, out)
    fake = fixture()
    fake.headers["Retry-After"] = "20"
    out = fake.lookup()
    check("a Retry-After throttle discards tentative reuse", out["stop_reason"] == "retry-after", out)
    fake = fixture()
    fake.event["action"] = "opened"
    out = fake.lookup()
    check("an ineligible event spends no history budget", out["requests"] == 0
          and out["stop_reason"] == "ineligible-event", out)
    opened = planner.pass_record(fake.event, fake.context, pass_config, git.directory)
    check("an opened pull request can record its own checkout", opened["merge_sha"] == merge)
    fake = fixture()
    fake.event["before"] = git.commit(base, {"unrelated.md": "unrelated\n"})
    out = fake.lookup()
    check("a rewind or unrelated before SHA spends no history requests",
          out["requests"] == 0 and out["stop_reason"] == "non-forward-push", out)
    fake = fixture()
    fake.event["before"] = head3
    out = fake.lookup()
    check("a non-forward push spends no history budget", out["requests"] == 0
          and out["stop_reason"] == "missing-forward-push", out)
    fake = fixture()
    fake.context["run_attempt"] = 2
    out = fake.lookup()
    check("a rerun spends no history budget", out["requests"] == 0
          and out["stop_reason"] == "ineligible-event", out)

    fake = fixture()
    source = fake.record(middle_id)
    source["merge_sha"] = "a" * 40
    fake.set_record(middle_id, source)
    out = fake.lookup()
    check("a missing merge object is rebuilt from the recorded base and head",
          out["units"]["selfhost[5/9]"].get("run_id") == int(middle_id), out)

    bad_head = git.commit(head1, {"scripts/ci_plan.py": "untrusted planner\n"})
    clean_head = git.commit(bad_head, {"scripts/ci_plan.py": "trusted planner\n"})
    fixed_head = git.commit(clean_head, {"later.md": "later\n"})
    bad_merge = git.merge(base, fixed_head)
    fake = fixture()
    fake.current_head, fake.current_merge = fixed_head, bad_merge
    fake.context["sha"] = bad_merge
    fake.event["before"], fake.event["after"] = clean_head, fixed_head
    fake.event["pull_request"]["head"]["sha"] = fixed_head
    fake.current["head_sha"] = fixed_head
    fake.runs[middle_id]["head_sha"] = bad_head
    out = fake.lookup()
    check("a malicious old planner is rejected before its fabricated clean log",
          out["stop_reason"] == "protected-change" and out["requests"] == 2
          and not any("/jobs" in url for url in fake.urls), out)

    bad_head = git.commit(head1, {"nested/.gitattributes": "* -text\n"})
    clean_head = git.commit(bad_head, {"nested/.gitattributes": None})
    fixed_head = git.commit(clean_head, {"later.md": "later\n"})
    bad_merge = git.merge(base, fixed_head)
    fake = fixture()
    fake.current_head, fake.current_merge = fixed_head, bad_merge
    fake.context["sha"] = bad_merge
    fake.event["before"], fake.event["after"] = clean_head, fixed_head
    fake.event["pull_request"]["head"]["sha"] = fixed_head
    fake.current["head_sha"] = fixed_head
    fake.runs[middle_id]["head_sha"] = bad_head
    out = fake.lookup()
    check("a source with changed nested attributes cannot supply a pass after they are restored",
          out["stop_reason"] == "protected-change" and not any("/jobs" in url for url in fake.urls), out)

    advanced = git.commit(base, {".github/workflows/iyi.yml": "changed upstream workflow\n"})
    advanced_merge = git.merge(advanced, head3)
    fake = fixture()
    fake.current_merge = advanced_merge
    fake.context["sha"] = advanced_merge
    fake.event["pull_request"]["base"]["sha"] = advanced
    out = fake.lookup()
    check("a protected master change refuses reuse before any history request",
          out["stop_reason"] == "protected-change" and out["requests"] == 0, out)

    advanced = git.commit(base, {"src/compiler/base_change.iyi": "changed upstream\n"})
    advanced_merge = git.merge(advanced, head3)
    fake = fixture()
    fake.current_merge = advanced_merge
    fake.context["sha"] = advanced_merge
    fake.event["pull_request"]["base"]["sha"] = advanced
    out = fake.lookup()
    check("a base-only input change reaches and invalidates every self-host leg",
          "reason" in out["units"]["selfhost[5/9]"], out)

    with_old = git.commit(head1, {"bench/removed_reader.sh": "read\n"})
    without_old = git.commit(with_old, {"bench/removed_reader.sh": None})
    deleted_merge = git.merge(base, without_old)
    fake = fixture()
    fake.current_merge = deleted_merge
    fake.context["sha"] = deleted_merge
    fake.event["before"], fake.event["after"] = with_old, without_old
    fake.event["pull_request"]["head"]["sha"] = without_old
    fake.current["head_sha"] = without_old
    fake.runs[middle_id]["head_sha"] = with_old
    for page in fake.pages[middle_id]:
        for row in page["jobs"]:
            row["head_sha"] = with_old
    old_merge = git.merge(base, with_old)
    fake.set_record(middle_id, {**fake.record(middle_id), "head_sha": with_old,
                                "merge_sha": old_merge, "tree_sha": git.tree(old_merge)})
    out = fake.lookup()
    check("an unresolved deleted direct bench reader blocks reuse",
          out["stop_reason"] == "deleted-bench-reach", out)

    renamed = git.commit(with_old, {"bench/removed_reader.sh": None, "bench/renamed_reader.sh": "read\n"})
    diff = planner.PassGit(git.directory, planner.time.monotonic() + 20).changed(git.tree(with_old), git.tree(renamed))
    check("a rename contributes both the deleted and added names",
          set(diff) == {("D", "bench/removed_reader.sh"), ("A", "bench/renamed_reader.sh")}, diff)

    old_base = git.commit(base, {"src/compiler/backmerge.iyi": "original\n"})
    old_head = git.commit(old_base, {"feature.md": "feature\n"})
    new_base = git.commit(old_base, {"src/compiler/backmerge.iyi": "upstream\n"})
    backmerged = git.merge(old_head, new_base)
    restored = git.commit(backmerged, {"src/compiler/backmerge.iyi": "original\n"})
    old_merge = git.merge(old_base, old_head)
    restored_merge = git.merge(new_base, restored)
    fake = fixture()
    fake.current_merge = restored_merge
    fake.context["sha"] = restored_merge
    fake.event["before"], fake.event["after"] = backmerged, restored
    fake.event["pull_request"]["head"]["sha"] = restored
    fake.event["pull_request"]["base"]["sha"] = new_base
    fake.current["head_sha"] = restored
    fake.runs[middle_id]["head_sha"] = old_head
    for page in fake.pages[middle_id]:
        for row in page["jobs"]:
            row["head_sha"] = old_head
    fake.set_record(middle_id, {**fake.record(middle_id), "base_sha": old_base, "head_sha": old_head,
                                "merge_sha": old_merge, "tree_sha": git.tree(old_merge)})
    delta = planner.PassGit(git.directory, planner.time.monotonic() + 20).changed(
        git.tree(old_merge), git.tree(restored_merge))
    out = fake.lookup()
    check("a master backmerge with a restored path compares the tested trees",
          delta == [] and out["units"]["selfhost[5/9]"].get("run_id") == int(middle_id), (delta, out))

    names, expected_names, templates = planner.pass_job_names(actual_jobs)
    check("the workflow matrix map has eight RG3 legs and all nine legs per self-host",
          len(expected_names["stale-rg3"]) == 8
          and all(f"{host}[{shard}/9]" in expected_names for host in planner.SHARDED_PASSES
                  for shard in range(1, 10)) and len(templates) == 8)
    changed_jobs = copy.deepcopy(actual_jobs)
    changed_jobs["stale-rg3"]["text"] = changed_jobs["stale-rg3"]["text"].replace(
        'observe: ["0", "1"]', 'observe: ["0", "1", "2"]')
    try:
        planner.pass_job_names(changed_jobs)
        axes_rejected = False
    except planner.PassError:
        axes_rejected = True
    check("an unexpected matrix axis value is rejected", axes_rejected)
    changed_jobs = copy.deepcopy(actual_jobs)
    changed_jobs["stale-rg3"]["text"] = changed_jobs["stale-rg3"]["text"].replace(
        '        observe: ["0", "1"]', '        observe: ["0", "1"]\n        include:\n          - target: other')
    try:
        planner.pass_job_names(changed_jobs)
        clause_rejected = False
    except planner.PassError:
        clause_rejected = True
    check("an unexpected matrix include is rejected", clause_rejected)

print()
if failures:
    print(f"ci_plan exercise: {len(failures)} check(s) failed")
    sys.exit(1)
print("ci_plan exercise: every check held")
