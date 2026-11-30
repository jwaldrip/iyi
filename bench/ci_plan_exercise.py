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
shard for each host, a gate `bench/selfhost_gates.slices` slices there once
for each slice. A deal that drops a gate or a slice, or puts one in two
shards, is refused by the same check. A sliced gate is held to what slicing
relies on: its proofs go through `bench/lib/mutation.sh` with literal labels,
its slices together make every proof once, and no row says the whole gate
is known to fail where it is sliced. It runs no gate.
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
      "std-siblings" in jobs and reason.startswith("only bench files changed"), f"{reason}: {sorted(jobs)}")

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
    (["src/compiler/codegen/codegen.iyi"], "a self-host compiler source"),
    (["bench/selfhost_lexer_exercise.sh"], "a self-host gate"),
    (["bench/native_elf_run.sh"], "the native Linux ELF execution gate"),
    (["bench/native_pe_exercise.sh"], "the native PE linker gate"),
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

    selected, reason = planner.plan(planner.parse_jobs(workflow), "pull_request", "", ["bench/std_one.eiy"], bench)
    check("a plan of one bench file is its jobs, what they need, and the docs gates",
          selected == {"alpha", "docs"} and reason.startswith("only bench files changed"), f"{reason}: {sorted(selected)}")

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
    no shard or in more than one, a name that is not one the deal should hold, a shard
    out of range. *gates* is every name the deal should hold: a gate, or one slice of a
    sliced gate."""
    problems = []
    seen = Counter(name for _, _, name in rows)
    problems += [f"{name} is in {seen[name]} shards" for name in gates if seen[name] != 1]
    problems += [f"{name} is not a gate on disk, or a slice the slices file gives one" for name in seen if name not in gates]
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

HOSTS = ("linux-x86_64", "windows-x86_64", "darwin-arm64")
on_disk = sorted(p.name[:-3] for p in (ROOT / "bench").iterdir()
                 if p.is_file() and re.match(r"^(selfhost|native)_.*_exercise\.sh$", p.name))

# bench/selfhost_gates.slices: the gates a host runs as N slices. A sliced gate is N runs in the deal, and
# slicing is sound only for a gate whose proofs every run deals alike.
slices_file = ROOT / "bench" / "selfhost_gates.slices"
sliced, slice_problems = {}, []
for line in slices_file.read_text(encoding="utf-8").splitlines() if slices_file.is_file() else []:
    parts = line.split()
    if not parts or parts[0].startswith("#"):
        continue
    if len(parts) != 4 or not all(re.fullmatch(r"-|[1-9][0-9]*", count) for count in parts[1:]):
        slice_problems.append(f"not a gate and a count or - for each of the three hosts: {line}")
    elif parts[0] not in on_disk:
        slice_problems.append(f"{parts[0]} is not a gate on disk")
    elif parts[0] in sliced:
        slice_problems.append(f"{parts[0]} has two rows")
    else:
        sliced[parts[0]] = {host: int(count) for host, count in zip(HOSTS, parts[1:])
                            if count != "-" and int(count) >= 2}
check("bench/selfhost_gates.slices gives gates on disk a count or - for each of the three hosts, one row a gate",
      not slice_problems, "\n".join(slice_problems))

mutation_lib = ROOT / "bench" / "lib" / "mutation.sh"
known_file = ROOT / "bench" / "selfhost_gates.known"
known_rows = {tuple(line.split()[:2]) for line in (known_file.read_text(encoding="utf-8").splitlines()
                                                   if known_file.is_file() else [])
              if len(line.split()) >= 2 and not line.startswith("#")}
DEALT = ('. "$1" > /dev/null || exit 9; while IFS= read -r label; do '
         'if mutation_dealt_elsewhere "$label"; then echo "0 $label"; else echo "1 $label"; fi; done')
for gate, counts in sorted(sliced.items()):
    text = (ROOT / "bench" / f"{gate}.sh").read_text(encoding="utf-8")
    labels, loose = [], []
    for line in text.splitlines():
        if line.lstrip().startswith("#") or not re.search(r"\bprove_mutation(_all)?\s", line):
            continue
        found = re.search(r"\bprove_mutation(?:_all)?\s+\"([^\"$`\\]*)\"", line)
        if found:
            labels.append(found.group(1))
        else:
            loose.append(line.strip())
    distinct = sorted(set(labels))
    check(f"{gate} is sliced: it makes its proofs through bench/lib/mutation.sh and defines no prover of its own",
          re.search(r'^\s*\. "\$REPO/bench/lib/mutation\.sh"', text, re.M) is not None and bool(labels)
          and re.search(r"^\s*prove_mutation(_all)?\s*\(\)", text, re.M) is None,
          f"{len(labels)} proofs found")
    check(f"{gate}: every proof's label is literal text, so each run of the gate deals it alike",
          not loose, "\n".join(loose[:5]))
    for host in sorted(counts):
        check(f"{gate} has no row in bench/selfhost_gates.known for {host}, where it is sliced",
              (host, gate) not in known_rows, "a row there says the whole gate fails; one slice cannot say that")
    for count in sorted(set(counts.values())):
        made = Counter()
        for k in range(1, count + 1):
            dealt = subprocess.run(["bash", "-c", DEALT, "bash", str(mutation_lib)], input="\n".join(distinct) + "\n",
                                   capture_output=True, text=True, encoding="utf-8",
                                   env={**os.environ, "MUTATION_SLICE": f"{k}/{count}"})
            made.update(line[2:] for line in dealt.stdout.splitlines() if line.startswith("1 "))
        wrong = [f"{label}: made by {made[label]} of the {count} runs" for label in distinct if made[label] != 1]
        check(f"{gate}: its {count} slices together make each of its {len(distinct)} proofs once",
              bool(distinct) and not wrong, "\n".join(wrong[:5]) or "no proofs found")

# The prover under a slice: the run a proof is dealt to makes it, and every other run names that run and
# touches no file.
with tempfile.TemporaryDirectory() as scratch:
    subject = Path(scratch) / "subject.txt"
    subject.write_text("alpha\n", encoding="utf-8")
    PROVE = ('. "$1" || exit 9; status=0; for n in 1 2 3 4 5 6; do '
             'prove_mutation "proof $n" "$2" alpha beta -- grep -q alpha "$2" || status=1; done; exit "$status"')
    slice_runs = [subprocess.run(["bash", "-c", PROVE, "bash", str(mutation_lib), str(subject)], capture_output=True,
                                 text=True, encoding="utf-8", env={**os.environ, "MUTATION_SLICE": f"{k}/2"})
                  for k in (1, 2)]
    problems = [f"slice {k}/2 exited {ran.returncode}: {ran.stdout}{ran.stderr}"
                for k, ran in enumerate(slice_runs, 1) if ran.returncode != 0]
    for n in range(1, 7):
        owners = [k for k, ran in enumerate(slice_runs, 1) if f"    caught: proof {n}\n" in ran.stdout]
        if len(owners) != 1:
            problems.append(f"proof {n} was made by runs {owners}, not by one")
        elif f"    dealt to slice {owners[0]} of 2: proof {n}\n" not in slice_runs[2 - owners[0]].stdout:
            problems.append(f"proof {n}: the other run did not name slice {owners[0]}")
    if subject.read_text(encoding="utf-8") != "alpha\n":
        problems.append("the file the proofs patch was left changed")
    check("under MUTATION_SLICE a proof is made by the one run it is dealt to, and the other run names that run",
          not problems, "\n".join(problems))


def runs_for(host):
    """What a host's deal holds: each gate once, a sliced gate once for each of its slices."""
    runs = []
    for gate in on_disk:
        count = sliced.get(gate, {}).get(host, 1)
        runs += [f"{gate}:{k}/{count}" for k in range(1, count + 1)] if count >= 2 else [gate]
    return runs


deals = {}
for host in HOSTS:
    listing = subprocess.run(["bash", str(driver), "--list", str(shards)], cwd=ROOT,
                             capture_output=True, text=True, encoding="utf-8",
                             env={**{k: v for k, v in os.environ.items() if k != "SELFHOST_LANES"}, "SELFHOST_HOST": host})
    rows, unexpected = [], []
    for line in listing.stdout.splitlines():
        if not line or line.startswith("#"):
            continue
        found = re.fullmatch(r"(\d+) (\d+) (\S+)( unweighted)?", line)
        if found:
            rows.append((int(found.group(1)), int(found.group(2)), found.group(3)))
        else:
            unexpected.append(line)
    expected = runs_for(host)
    deals[host] = rows
    problems = deal_problems(rows, expected, shards) + [f"unexpected line: {line}" for line in unexpected]
    check(f"{host}: the deal puts each of the {len(on_disk)} gates, a sliced one once per slice, in exactly one of {shards} shards",
          listing.returncode == 0 and bool(rows) and not problems,
          "\n".join(problems) or f"exit {listing.returncode}: {listing.stderr.strip()}")
    check(f"{host}: a deal that drops one gate is refused", bool(deal_problems(rows[1:], expected, shards)),
          "the check accepted a deal with a gate dropped")
    check(f"{host}: a deal that puts one gate in two shards is refused",
          bool(deal_problems(rows + rows[:1], expected, shards)), "the check accepted a gate in two shards")
    slice_rows = [row for row in rows if ":" in row[2]]
    if len(expected) != len(on_disk):
        check(f"{host}: a deal that drops one slice of a sliced gate is refused",
              bool(slice_rows) and bool(deal_problems([row for row in rows if row != slice_rows[0]], expected, shards)),
              "the check accepted a deal with a slice dropped")

# The lanes hold a memory limit. bench/selfhost_gates.memory is each gate's largest process, and what a shard's
# lanes can hold at one moment, the largest run of each lane, is within SELFHOST_LANE_MEMORY_MB on every host.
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


def is_large(run, peaks, unmeasured, limit):
    """Whether two of *run*'s largest process are over *limit*: the runs the deal spreads first."""
    return 2 * peaks.get(run.split(":")[0], unmeasured) > limit


def deal_uneven(rows, shards, peaks, unmeasured, limit):
    """What is uneven in a deal, as *rows* of (shard, weight, run) say it. The large runs are dealt first,
    each to the shard with the least weight of them so far, so no two shards differ in that weight by more
    than the heaviest large run. The rest then go by all the weight so far, so no two shards differ in
    weight by more than the heaviest run."""
    uneven = []
    for what, chosen in (("large runs", [row for row in rows if is_large(row[2], peaks, unmeasured, limit)]),
                         ("runs", rows)):
        load = [sum(weight for shard, weight, _ in chosen if shard == k) for k in range(1, shards + 1)]
        heaviest = max((weight for _, weight, _ in chosen), default=0)
        if max(load) - min(load) > heaviest:
            uneven.append(f"the {what}: shard {load.index(max(load)) + 1} holds {max(load)} s and shard "
                          f"{load.index(min(load)) + 1} holds {min(load)} s, more than the heaviest of them apart ({heaviest} s)")
    return uneven


check("the deal's evenness check sees every large run in one shard, and passes them spread",
      bool(deal_uneven([(1, 9, "a"), (1, 9, "b"), (2, 9, "c"), (2, 9, "d")], 2, {"a": 7, "b": 7, "c": 1, "d": 1}, 7, 10))
      and not deal_uneven([(1, 9, "a"), (2, 9, "b"), (1, 9, "c"), (2, 9, "d")], 2, {"a": 7, "b": 7, "c": 1, "d": 1}, 7, 10)
      and bool(deal_uneven([(1, 9, "a"), (1, 9, "c"), (1, 9, "d"), (2, 9, "b")], 2, {"a": 7, "b": 7, "c": 1, "d": 1}, 7, 10)),
      "the check that holds the deal to its two rounds does not tell those apart")
for host in HOSTS:
    uneven = deal_uneven(deals[host], shards, memory, largest_row, lane_limit)
    large_runs = [run for _, _, run in deals[host] if is_large(run, memory, largest_row, lane_limit)]
    check(f"{host}: the deal spreads its {len(large_runs)} large runs over the shards first, and then the rest by weight",
          bool(large_runs) and not uneven, "\n".join(uneven) or "no run is large by bench/selfhost_gates.memory")


def lanes_uneven(rows, weights, lanes, limit, peaks, unmeasured):
    """The shards of *rows*, (shard, lane, run), whose heaviest lane holds more than the lane deal allows.
    The runs that must be in lane 1 are placed first and every other run then goes to the lightest lane,
    so the heaviest lane holds at most what lane 1 must, or an even share of the shard and the heaviest
    free run's place in it."""
    uneven = []
    for shard in sorted({row[0] for row in rows}):
        runs = [(lane, run) for s, lane, run in rows if s == shard]
        top = max(peaks.get(run.split(":")[0], unmeasured) for _, run in runs)
        must = [run for _, run in runs if top + (lanes - 1) * peaks.get(run.split(":")[0], unmeasured) > limit]
        free = [run for _, run in runs if run not in must]
        held = sum(weights[run] for run in must)
        allowed = max(held, (sum(weights[run] for _, run in runs)
                             + (lanes - 1) * max((weights[run] for run in free), default=0)) / lanes)
        heaviest = max(sum(weights[run] for lane, run in runs if lane == k) for k in range(1, lanes + 1))
        if heaviest > allowed:
            uneven.append(f"shard {shard}: its heaviest lane holds {heaviest} s, and the deal allows {allowed:.0f}")
    return uneven


check("the lanes' evenness check sees a free run piled on the lane that holds the large ones, and passes it beside them",
      bool(lanes_uneven([(1, 1, "a"), (1, 1, "b"), (1, 2, "c")], {"a": 9, "b": 9, "c": 1}, 2, 10, {"a": 7, "b": 1, "c": 1}, 7))
      and not lanes_uneven([(1, 1, "a"), (1, 2, "b"), (1, 2, "c")], {"a": 9, "b": 9, "c": 1}, 2, 10, {"a": 7, "b": 1, "c": 1}, 7),
      "the check that holds the lane deal to its order does not tell those apart")


def over_limit(rows, lanes, limit, peaks, unmeasured):
    """The shards of *rows*, (shard, lane, run), whose lanes can hold more than *limit* MB at one moment by
    *peaks*: the largest run of each lane together. A run with no peak counts as *unmeasured*."""
    over = []
    for shard in sorted({row[0] for row in rows}):
        tops = [max((peaks.get(run.split(":")[0], unmeasured) for s, lane, run in rows if s == shard and lane == k),
                    default=0) for k in range(1, lanes + 1)]
        if sum(tops) > limit:
            over.append(f"shard {shard}: {' + '.join(map(str, tops))} = {sum(tops)} MB, over {limit}")
    return over


check("the limit's check sees two runs that do not fit in two lanes of one shard, and passes two that do",
      bool(over_limit([(1, 1, "a"), (1, 2, "b")], 2, 10, {"a": 6, "b": 5}, 9))
      and not over_limit([(1, 1, "a"), (1, 2, "b")], 2, 10, {"a": 5, "b": 5}, 9)
      and bool(over_limit([(1, 1, "a"), (1, 2, "b")], 2, 10, {"a": 2}, 9))
      and not over_limit([(1, 1, "a"), (2, 2, "b")], 2, 10, {"a": 6, "b": 5}, 9),
      "the check that holds the lanes to the limit does not tell those apart")
for host in HOSTS:
    for lanes in (2, 3):
        listing = subprocess.run(["bash", str(driver), "--list", str(shards)], cwd=ROOT,
                                 capture_output=True, text=True, encoding="utf-8",
                                 env={**{k: v for k, v in os.environ.items() if k != "SELFHOST_LANE_MEMORY_MB"},
                                      "SELFHOST_HOST": host, "SELFHOST_LANES": str(lanes)})
        rows, stated = [], []
        for line in listing.stdout.splitlines():
            found = re.fullmatch(r"(\d+)/(\d+) (\d+) (\S+)( unmeasured)?", line)
            if found:
                rows.append((int(found.group(1)), int(found.group(2)), found.group(4)))
                stated.append((found.group(4), int(found.group(3))))
        expected = runs_for(host)
        named = Counter(row[2] for row in rows)
        problems = [f"{run} is in {named[run]} lanes, not one" for run in expected if named[run] != 1]
        problems += [f"{run} is not a run of this host's deal" for run in named if run not in expected]
        problems += [f"{run} is in lane {lane}, not 1 to {lanes}" for _, lane, run in rows if not 1 <= lane <= lanes]
        problems += [f"{run}: listed at {mb} MB, and its row says {memory.get(run.split(':')[0], largest_row)}"
                     for run, mb in stated if mb != memory.get(run.split(":")[0], largest_row)]
        problems += over_limit(rows, lanes, lane_limit, memory, largest_row)
        problems += lanes_uneven(rows, {run: weight for _, weight, run in deals[host]}, lanes, lane_limit, memory, largest_row)
        check(f"{host}: with {lanes} lanes every run is in one lane, and a shard's lanes hold at most {lane_limit} MB at one moment",
              listing.returncode == 0 and lane_limit > 0 and bool(rows) and not problems,
              "\n".join(problems[:8]) or f"exit {listing.returncode}: {listing.stderr.strip()}")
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
for value in ("0/2", "3/2", "x"):
    refused = subprocess.run(["bash", "-c", '. "$1"', "bash", str(mutation_lib)], capture_output=True, text=True,
                             encoding="utf-8", env={**os.environ, "MUTATION_SLICE": value})
    check(f"MUTATION_SLICE={value} is refused by name, with exit 2",
          refused.returncode == 2 and f"MUTATION_SLICE={value}" in refused.stderr, refused.stdout + refused.stderr)

print()
if failures:
    print(f"ci_plan exercise: {len(failures)} check(s) failed")
    sys.exit(1)
print("ci_plan exercise: every check held")
