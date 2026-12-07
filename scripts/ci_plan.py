#!/usr/bin/env python3
"""Which jobs of .github/workflows/iyi.yml this run answers for.

    python3 scripts/ci_plan.py                      # in the workflow's `plan` job
    python3 scripts/ci_plan.py --event pull_request --files README.md bench/x.sh

A pull request runs the fast tier: the Linux build and the gates that answer in
minutes, plus the Windows binaries cross-compiled from it. Everything else - the
Windows, darwin and cursor shards, the samples round trip, the tarball - runs
for a push to master (the workflow's `on: push` names no other branch), a tag,
the nightly schedule and a manual dispatch. A pull
request does not stand in for those: a change that only the full set would
catch shows on master after the merge, and is reverted or fixed there.

The nightly run of a commit the full set already passed on master within
`RECHECK_AFTER` selects nothing: it would answer what the last run of that
commit answered, and it held the queue behind it - the third full run of one
unchanged master took 44 jobs while three pull requests waited. An unchanged
master is still run again once a week, for what moves under it: the runner
images, a tool installed at its latest. A run counts as a pass of the full
set when a job past the plan and the verdict succeeded in it: a nightly run
that selected nothing succeeds too, and counting it would move the week on
every night. If the runs cannot be asked about, the nightly run runs
everything.

Within a pull request the changed files narrow it further:

  - only docs (`*.md`, `doc/`, `editors/`): the docs gates, and the editor
    client's package when `editors/vscode/` changed;
  - only the compiler written in iyi, its tests, and bench files read by a
    job: those jobs and the docs gates;
  - anything under `.github/` or this script: the fast tier, and the jobs whose
    steps differ from the base branch's workflow. A change to how CI runs is
    proven by running what it changed, not by running everything; a change to
    this script or to the workflow's header runs the fast tier, which starts
    with `plan`. If the base workflow cannot be read, everything runs;
  - a stale-testing source, spec, observer or gate: the stale jobs on all
    three native platforms, in addition to the ordinary selection;
  - otherwise: the fast tier, plus every job that runs a changed bench file.

A job runs a bench file when one of its steps names it, or names a bench
script that runs, sources or finds it by a glob - followed as far as it goes,
so a job that runs `std_siblings.sh` runs every `std_*_exercise.sh` and what
they source. Only code is read: a name in a comment ran nothing, and was
once credited to whichever job the comment happened to sit in.

The declared `READ_BY` table adds jobs that read paths beyond the bench
scripts their steps reach. For a file under a bench directory, reach follows
only a reference to that directory or to a matching path within it.

A job is selected with the jobs it `needs`, so a selection never waits on a
skipped job, and with the rest of a job that was cut in two for time
(`HALVES`): a pull request that ran the whole job before the cut runs all of
it still. The selection is printed, and written to `$GITHUB_OUTPUT` as a
JSON list, `jobs=`, when that is set.

Where a host proves its mutations is planned here too (`proof_plan`). On a
pull request, and on a dispatched run of a branch, darwin and Windows leave
to Linux the proofs Linux can run (`bench/lib/mutation.sh`), and a job after
the shards fails when Linux did not catch one (`bench/proof_ledger.py`). A
host proves everything itself when the change could make a proof behave
differently there than on Linux, a gate proves everything on every host when
a file it reads changed (`GateReads`), and every host proves everything when
the change touches what runs or checks the proofs, or a bench file whose
reader cannot be named. A push, a tag, the nightly run and a dispatched run
of the default branch prove everything on every host. The plan is written
as `mutation_defer_darwin=` and `mutation_defer_windows=` (the proving host,
or empty) and `mutation_prove_here=` (gate names, separated by spaces).
"""
import argparse
import fnmatch
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "iyi.yml"
BENCH = ROOT / "bench"

# A file a step or a script names: a basename, after `bench/` or `bench\`
# where it has one. `*`, `${VAR}` and `$VAR` in it stand for any name, which
# is how `std_siblings.sh` finds the module exercises and `module_test.sh`
# names a module's test.
FILE_NAME = re.compile(r"((?:bench[/\\])?)([A-Za-z0-9_*${}]+\.(?:sh|py|iyi|eiy|cr|c|go|mjs))\b")
# What can run, build or read another file here: a script, and a program
# that reads its own template or fixture.
CALLER_SUFFIXES = (".sh", ".py", ".iyi", ".mjs")
VARIABLE = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*")
# A data file's name as a script writes it - a floor, a table, a list, with
# any suffix - and `bench/` before it when it is there.
DATA_NAME = re.compile(
    r"((?:bench[/\\])?)((?:\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@*#]|\{[^}\s]*\}|[A-Za-z0-9_.*?-])+)")
# What stands for any text in such a name: a shell variable or parameter, and
# a `{}` field of a Python string.
ANY_TEXT = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@*#]|\{[^}\s]*\}")
# A directory under bench/ as a text names it, with the path within it when
# one follows: `bench/fixtures`, `bench/lib/host.sh`, `bench\fixtures\$name.iyi`.
NESTED = re.compile(
    r"(?<![A-Za-z0-9_])bench[/\\]([A-Za-z0-9_.-]+)(?![A-Za-z0-9_.-])(?:[/\\]([A-Za-z0-9_*${}./\\-]+))?")
# A path into a directory under bench/ that is built from parts: what follows
# `__file__` or a quoted `bench` on its line, and a name in quotes within that
# (`Path(__file__).resolve().parent / "build_speed"`,
# `ROOT / "bench" / "build_speed" / "hello.go"`).
FROM_PARTS = re.compile(r"""(?:__file__|["']bench["'])([^\n]*)""")
QUOTED_PART = re.compile(r"""(?<=["'])[A-Za-z0-9_.-]+(?=["'])""")

# The jobs a pull request runs whatever it touches. `docs` and `vscode` take
# seconds; the rest are the Linux build and what it feeds that finishes within
# the compiler specs' twenty-odd minutes.
FAST = ["build", "format", "iyi", "stale-rg3", "compiler-specs", "stdlib-specs", "targets",
        "cross-objects", "cross-run", "windows-probe", "windows-collector",
        "windows-runtime", "docs", "vscode"]

# The self-host gates compile and check the compiler written in iyi
# (`src/compiler/`), and the bench files and fixtures they read. A change to
# any of those selects all four host jobs and the Linux oracle producer.
# The Windows build, like darwin-build, is selected through a host job's
# `needs`; a change that selects no consumer does not build it.
SELFHOST = ["selfhost", "selfhost-ir-oracle", "selfhost-darwin", "selfhost-windows",
            "selfhost-proofs", "selfhost-linux-arm64"]

# Selecting the Windows shards used to select the Linux shards through `needs`.
# Keep that coverage without making Windows wait for the shards. Whenever the
# Linux shards run, select their oracle and the cross-host proof ledger check.
SELECT_WITH = {"selfhost-windows": ["selfhost"], "selfhost": ["selfhost-ir-oracle", "selfhost-proofs"]}

# These paths do not reach the fast-tier jobs beyond the formatter and docs.
# The planner exercise checks that declaration against the jobs and scripts.
PORT_ONLY = {
    "the compiler written in iyi": lambda p: p.startswith("src/compiler/") and p.endswith((".iyi", ".ir")),
    "iyi's own tests": lambda p: p.startswith("test/"),
}

# These jobs read paths beyond the bench scripts their steps reach.
READ_BY = [
    ("a .cr or .iyi file, which the formatter checks", lambda p: p.endswith((".cr", ".iyi")), ["format"]),
    ("the compiler written in iyi", PORT_ONLY["the compiler written in iyi"], SELFHOST),
    ("a self-host path, read by the self-host gates", lambda p: is_selfhost(p), SELFHOST),
    ("this script, which bench/selfhost_formatter_exercise.sh imports", lambda p: p == "scripts/ci_plan.py", SELFHOST),
    ("what the self-built compile tool compiles: the compiler written in iyi, the prelude, the library and "
     "iyi's tests; and the list of tests it waits on, which no script names with a suffix this reads",
     lambda p: ((p.startswith(("src/compiler/", "src/iyi/", "src/std/")) and p.endswith((".iyi", ".ir")))
                or p.startswith("test/") or re.fullmatch(r"bench/std_\w+_test\.iyi", p) is not None
                or p == "bench/selfbuilt_tests.waits"),
     ["selfbuilt"]),
]

# Changes to a stale input must exercise the same acceptance, gates and
# fresh-runner audit on each native platform, even for a bench-only PR.
STALE_JOBS = {
    "iyi", "compiler-specs", "stale-rg3", "stale-callpath", "stale-equivalence", "stale-fresh",
    "stale-darwin", "stale-darwin-gates", "stale-darwin-fresh",
    "stale-windows", "stale-windows-gates", "stale-windows-fresh",
}
STALE_FILES = {
    "src/compiler/iyi/semantic/effects.cr",
    "src/compiler/iyi/semantic/observers.cr",
    "src/compiler/iyi/build_inputs.cr",
    "src/compiler/iyi/command/test.cr",
    "src/std/observe.iyi",
}
STALE_PREFIXES = ("src/compiler/iyi/stale/", "spec/compiler/stale/", "bench/stale_")

# Not selected by this script: `plan` is the script, `result` reads every
# selected job's outcome, and `release` gates itself on a `v*` tag.
NOT_PLANNED = {"plan", "result", "release"}

# One job's steps cut into jobs that run side by side, because one runner
# took too long for all of them: a selection that takes one takes them all.
HALVES = [{"samples", "samples-surfaces"}]

FULL_EVENTS = {"push", "schedule", "workflow_dispatch"}

# How long a commit's passing full run stands for it at night.
RECHECK_AFTER = timedelta(days=7)

# Where darwin and Windows prove their mutations (`proof_plan`). Linux proves
# every mutation on every run, so it is the host the others leave proofs to.
PROVING_HOST = "linux-x86_64"
# A deferring host: the output its choice is written to, and the jobs whose
# definition is that host's own runner and toolchain.
DEFERRING_HOSTS = {
    "darwin-arm64": ("mutation_defer_darwin", ("selfhost-darwin", "darwin-build")),
    "windows-x86_64": ("mutation_defer_windows", ("selfhost-windows",)),
}
# What runs, lists and checks the proofs, and what decides this plan. A change
# to one of them changes the reason a proof may be left to another host.
PROOF_MACHINERY = {
    "bench/lib/mutation.sh", "bench/selfhost_gates.hostproofs", "bench/proof_ledger.py", "scripts/ci_plan.py",
}
# The parts of the workflow the proofs left to Linux rest on: everything above
# `jobs:`, the job that runs this script, and the job that checks that Linux
# caught each proof left to it. The Linux shards need no rule of their own:
# that check fails when they stop catching one.
PROOF_JOBS = {"header", "plan", "selfhost-proofs"}
# Source one host alone builds for or runs, by the platform its path names: a
# change to it can move a proof there and nowhere else. amd64 code runs on
# Linux too, but its Windows calling convention runs on Windows alone.
HOST_SOURCE = {
    "windows-x86_64": re.compile(r"win64|windows|win32|msvc|coff|amd64|x86_64|(?:^|[/_])pe[_./]"),
    "darwin-arm64": re.compile(r"macho|darwin|macos|aarch64|arm64"),
}
# A comparison of two commits lists this many changed files and no more.
COMPARE_LISTS = 300


def parse_jobs(text):
    """Each job's id, the ids it needs, and its block of the workflow."""
    jobs = {}
    lines = text.splitlines()
    try:
        first = lines.index("jobs:") + 1
    except ValueError:
        sys.exit("ci_plan: no top-level `jobs:` in the workflow")
    current = None
    for line in lines[first:]:
        header = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if header:
            current = header.group(1)
            jobs[current] = {"needs": [], "text": []}
        elif current:
            jobs[current]["text"].append(line)
    for job in jobs.values():
        block = "\n".join(job["text"])
        job["text"] = block
        found = re.search(r"^    needs:[ \t]*(.*?)$", block, re.M)
        if not found:
            continue
        value = found.group(1).strip()
        if value.startswith("["):
            # A flow list may wrap: read on to its closing bracket.
            rest = block[found.start(1):]
            value = rest[:rest.index("]") + 1]
            job["needs"] = [n.strip() for n in value.strip("[]").split(",") if n.strip()]
        elif value:
            job["needs"] = [value]
        else:
            after = block[found.end():].splitlines()[1:]
            for item in after:
                listed = re.match(r"^      - ([A-Za-z0-9_-]+)\s*$", item)
                if not listed:
                    break
                job["needs"].append(listed.group(1))
    return jobs


def pull_request_files(event_path, token, repository):
    with open(event_path, encoding="utf-8") as f:
        number = json.load(f)["pull_request"]["number"]
    files = []
    for page in range(1, 31):  # the API stops at 3000 files
        url = (f"https://api.github.com/repos/{repository}/pulls/{number}"
               f"/files?per_page=100&page={page}")
        request = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
        })
        with urllib.request.urlopen(request, timeout=30) as response:
            batch = json.load(response)
        files += [entry["filename"] for entry in batch]
        # A rename's old name was changed too: a moved gate still ran there.
        files += [entry["previous_filename"] for entry in batch if entry.get("previous_filename")]
        if len(batch) < 100:
            return files
    # Past the API's limit the list is not the change: run everything.
    return None


def github_get(url, token):
    request = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
    })
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def job_title(job_id, jobs):
    """The name a job's runs carry: its `name:`, or its id without one."""
    found = re.search(r'^    name:\s*"?([^"\n]*?)"?\s*$', jobs[job_id]["text"], re.M)
    return found.group(1) if found else job_id


def last_full_pass(runs, ran):
    """When the newest of *runs* that ran the full set was made, or None: an
    event that runs it, and *ran(run)* - a job past the plan and the verdict
    that succeeded. A nightly run that selected nothing succeeds as well, and
    counted as a pass it moved the week on every night, so an unchanged
    master would never have been run again."""
    for run in sorted(runs, key=lambda run: run["created_at"], reverse=True):
        if run["event"] in FULL_EVENTS and ran(run):
            return datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
    return None


def full_set_passed(sha, token, repository, bookkeeping):
    """When the full set last passed on master at *sha*. *bookkeeping* is the
    names of the jobs every run has, which say nothing about what ran."""
    actions = f"https://api.github.com/repos/{repository}/actions"
    runs = github_get(f"{actions}/workflows/iyi.yml/runs?branch=master&head_sha={sha}&status=success&per_page=50",
                      token)["workflow_runs"]

    def ran(run):
        jobs = github_get(f"{actions}/runs/{run['id']}/jobs?per_page=100", token)["jobs"]
        return any(job["conclusion"] == "success" and job["name"] not in bookkeeping for job in jobs)

    return last_full_pass(runs, ran)


def is_doc(path):
    return path.endswith(".md") or path.startswith(("doc/", "editors/"))


def is_selfhost(path):
    return ((path.startswith("src/compiler/") and path.endswith((".iyi", ".ir")))
            or path.startswith(("bench/selfhost_", "bench/native_", "bench/macro_", "bench/fixtures/"))
            or path in ("bench/lib/host.sh", "bench/lib/native_pe.sh"))


def is_stale(path):
    return path in STALE_FILES or path.startswith(STALE_PREFIXES)


def code(text):
    """*text* without its whole-line comments, in YAML, shell and Python alike."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def named_files(text, names):
    """The files of *names* that *text*'s code names, a glob or a variable in
    a name standing for any. A name that is nothing but a wildcard counts only
    after `bench/`: `"$WORK"/*.iyi` is a scratch directory, `bench\\*.iyi` is
    every program here."""
    found = set()
    for prefix, written in FILE_NAME.findall(code(text)):
        pattern = VARIABLE.sub("*", written)
        if not pattern.rsplit(".", 1)[0].strip("*") and not prefix:
            continue
        found.update(fnmatch.filter(names, pattern))
    return found


def bench_texts(directory=BENCH):
    """Each file directly under bench/, by name, with its text."""
    return {path.name: path.read_text(encoding="utf-8", errors="ignore")
            for path in directory.iterdir() if path.is_file()}


def nested_texts(directory=BENCH):
    """Each file in a directory under bench/, by its path from bench/, with
    its text when it is a shell or Python script and "" when it is not."""
    found = {}
    for path in directory.rglob("*"):
        if path.is_file() and path.parent != directory:
            name = path.relative_to(directory).as_posix()
            found[name] = path.read_text(encoding="utf-8", errors="ignore") if name.endswith((".sh", ".py")) else ""
    return found


def nested_names(text):
    """The directories under bench/ that *text* names: for each, the paths
    within it that the text writes, as patterns with a variable standing for
    any name, and None for the directory by itself, which is every file in it.

    A name in quotes on a line that builds a path from the script's own place
    or from `bench` is the directory by itself: what the line puts after the
    name is not read. Every quoted name on such a line is kept, a file's
    included; `names_nested` asks only for a path's first part."""
    found = {}
    for directory, within in NESTED.findall(text):
        found.setdefault(directory, set()).add(VARIABLE.sub("*", within.replace("\\", "/")) if within else None)
    for rest in FROM_PARTS.findall(text):
        for directory in QUOTED_PART.findall(rest):
            found.setdefault(directory, set()).add(None)
    return found


def names_nested(named, path):
    """Whether *named*, a text's `nested_names`, reaches `bench/<directory>/...`
    *path*: by its directory, or by a pattern that the path within the
    directory, or that path's first part, matches."""
    parts = path.split("/")
    patterns = named.get(parts[1], ())
    if None in patterns:
        return True
    rest = "/".join(parts[2:])
    # A file at the top of bench/ that is gone has no path within a directory,
    # and a script may still use its name as one.
    first = parts[2] if len(parts) > 2 else ""
    return any(fnmatch.fnmatchcase(rest, pattern) or fnmatch.fnmatchcase(first, pattern) for pattern in patterns)


class Reach:
    """Who runs what: for each bench file the scripts whose code names it -
    what runs it, sources it or finds it by a glob - and for each job the
    bench files its steps name. Read once; a plan asks it once per file."""

    def __init__(self, jobs, bench):
        self.bench = bench
        names = list(bench)
        self.scripts = {name: code(text) for name, text in bench.items()
                        if name.endswith(CALLER_SUFFIXES)}
        self.called_by = {}
        for name, text in self.scripts.items():
            for callee in named_files(text, names) - {name}:
                self.called_by.setdefault(callee, set()).add(name)
        self.jobs = {name: code(job["text"]) for name, job in jobs.items() if name not in NOT_PLANNED}
        self.job_files = {name: named_files(text, names) for name, text in self.jobs.items()}
        self.nested = {name: nested_names(text) for name, text in self.scripts.items()}
        self.job_nested = {name: nested_names(text) for name, text in self.jobs.items()}

    def running_jobs(self, path):
        """The jobs whose steps or scripts reach `bench/...` *path*.

        A nested file is reached by a reference to its directory or a matching
        path within that directory, then by the callers of that reference. A
        reference is `bench/<directory>` as written, or the directory's name in
        quotes on a line that builds a path from the script's own place or from
        `bench` (`Path(__file__).resolve().parent / "build_speed"`,
        `ROOT / "bench" / "build_speed" / "hello.go"`). What such a line puts
        after the name is not read, so it reaches every file in the directory.
        """
        parts = path.split("/")
        nested = len(parts) != 2 or parts[1] not in self.bench
        if nested:
            start = {name for name, named in self.nested.items() if names_nested(named, path)}
        else:
            start = {parts[1]}
        reached = set(start)
        pending = list(start)
        while pending:
            for caller in self.called_by.get(pending.pop(), ()):
                if caller not in reached:
                    reached.add(caller)
                    pending.append(caller)
        return {name for name, files in self.job_files.items()
                if files & reached or (nested and names_nested(self.job_nested[name], path))}


def close_over_needs(jobs, selected):
    for halves in HALVES:
        if selected & halves:
            selected |= halves
    pending = list(selected)
    while pending:
        job = pending.pop()
        for need in jobs[job]["needs"] + SELECT_WITH.get(job, []):
            if need not in selected and need not in NOT_PLANNED:
                selected.add(need)
                pending.append(need)
    return selected


def touches_ci(files):
    return any(f.startswith(".github/") or f == "scripts/ci_plan.py" for f in files)


def base_workflow(event_path, token, repository):
    """The workflow as the pull request's base commit has it, or None."""
    if not (event_path and token and repository):
        return None
    try:
        with open(event_path, encoding="utf-8") as f:
            base = json.load(f)["pull_request"]["base"]["sha"]
    except (KeyError, OSError, ValueError):
        return None
    return workflow_at(base, token, repository)


def workflow_at(sha, token, repository):
    """The workflow as commit *sha* has it, or None."""
    if not (sha and token and repository):
        return None
    url = f"https://api.github.com/repos/{repository}/contents/.github/workflows/iyi.yml?ref={sha}"
    request = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.raw+json",
    })
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8")
    except OSError:
        return None


def changed_ci_jobs(jobs, base_text):
    """The jobs that are new in this workflow or whose code differs from the
    base workflow's, a comment aside; None when the base workflow is unknown.
    A change to the workflow's header (`on:`, `env:`, `concurrency:`) or to
    this script adds no job: it runs the fast tier, which starts with `plan`."""
    if base_text is None:
        return None
    base = parse_jobs(base_text)
    return {name for name, job in jobs.items()
            if name not in NOT_PLANNED and (name not in base or code(base[name]["text"]) != code(job["text"]))}


def branch_changes(repository, token, sha):
    """For a dispatched run: the files commit *sha* changes against the
    default branch, and the commit the two part at. `(None, None)` when the
    files cannot be listed whole, and `([], None)` for a commit the default
    branch already holds, which is a run of that branch."""
    try:
        default = github_get(f"https://api.github.com/repos/{repository}", token)["default_branch"]
        comparison = github_get(f"https://api.github.com/repos/{repository}/compare/{default}...{sha}", token)
        if not comparison["ahead_by"]:
            return [], None
        entries = comparison["files"]
        if len(entries) >= COMPARE_LISTS:
            return None, None
        files = [entry["filename"] for entry in entries]
        files += [entry["previous_filename"] for entry in entries if entry.get("previous_filename")]
        return files, comparison["merge_base_commit"]["sha"]
    except (KeyError, OSError, ValueError):
        return None, None


def workflow_changes(jobs, base_text, text):
    """What of the workflow differs from the base's, a comment aside: the ids
    of its jobs, `plan` and a removed job among them, and "header" for
    anything above `jobs:`. None when the base workflow is unknown."""
    if base_text is None:
        return None
    base = parse_jobs(base_text)
    changed = {name for name, job in jobs.items()
               if name not in base or code(base[name]["text"]) != code(job["text"])}
    changed |= set(base) - set(jobs)
    if code(base_text.split("\njobs:\n")[0]) != code(text.split("\njobs:\n")[0]):
        changed.add("header")
    return changed


def gate_scripts(bench):
    """The gates bench/selfhost_gates.sh runs, as its two globs find them."""
    return sorted(name for name in bench
                  if fnmatch.fnmatchcase(name, "selfhost_*_exercise.sh")
                  or fnmatch.fnmatchcase(name, "native_*_exercise.sh"))


class GateReads:
    """Which gates read a bench file: the gate that is the file, and each gate
    whose script names it or names a script that does, as far as the scripts
    go. The scripts are the ones `Reach` reads and the shell and Python
    scripts in the directories under bench/, so a floor that only a sourced
    library names is read by the gates that source the library.

    A script names another script as `named_files` reads it, a file in a
    directory as `names_nested` reads it, and a data file - a floor, a
    table, a list, whose suffix `FILE_NAME` does not read - by holding its
    name, or a word that matches it with a variable, a parameter or a glob
    standing for any text (`native_source_gaps.$HOST_ID.ceiling`).

    `reading` answers None for a file that is here and that no script and no
    job's step names: what reads it is unknown, which is not the same as
    nothing reading it."""

    def __init__(self, jobs, bench, nested):
        self.reach = Reach(jobs, bench)
        self.gates = {name[:-len(".sh")] for name in gate_scripts(bench)}
        self.here = set(bench) | set(nested)
        self.code = dict(self.reach.scripts)
        self.code.update({name: code(text) for name, text in nested.items() if text})
        self.named_by = {name: set(callers) for name, callers in self.reach.called_by.items()}
        for script, text in self.code.items():
            if "/" in script:
                for name in named_files(text, list(bench)):
                    self.named_by.setdefault(name, set()).add(script)
        self.nested = dict(self.reach.nested)
        self.nested.update({name: nested_names(text) for name, text in self.code.items() if "/" in name})
        self.spelled = {}
        self.namers = {}

    def patterns(self, script):
        """The words of *script*'s code that could be a data file's name with
        something standing for any text in it. A word that is nothing but
        that before its suffix counts only after `bench/`, as in `named_files`."""
        if script not in self.spelled:
            found = set()
            for prefix, written in DATA_NAME.findall(self.code[script]):
                pattern = ANY_TEXT.sub("*", written)
                stem, dot, suffix = pattern.rpartition(".")
                if (set("*?") & set(stem) and dot and suffix and not set("*?") & set(suffix)
                        and (stem.strip("*?.") or prefix)):
                    found.add(pattern)
            self.spelled[script] = found
        return self.spelled[script]

    def naming(self, name):
        """The scripts whose code names the file *name*, a path from bench/."""
        if name not in self.namers:
            if "/" in name:
                found = {script for script, named in self.nested.items()
                         if script != name and names_nested(named, "bench/" + name)}
            elif FILE_NAME.fullmatch(name):
                found = self.named_by.get(name, set())
            else:
                found = {script for script, text in self.code.items()
                         if name in text or any(fnmatch.fnmatchcase(name, pattern) for pattern in self.patterns(script))}
            self.namers[name] = found
        return self.namers[name]

    def job_names(self, name):
        """Whether a job's step names the file *name*, a path from bench/."""
        if "/" in name:
            return any(names_nested(named, "bench/" + name) for named in self.reach.job_nested.values())
        if FILE_NAME.fullmatch(name):
            return any(name in files for files in self.reach.job_files.values())
        return any(name in text for text in self.reach.jobs.values())

    def reading(self, path):
        """The gates that read `bench/...` *path*, or None for a file here
        that no script and no job's step names."""
        start = path[len("bench/"):]
        seen, pending = {start}, [start]
        while pending:
            for script in self.naming(pending.pop()):
                if script not in seen:
                    seen.add(script)
                    pending.append(script)
        gates = {name[:-len(".sh")] for name in seen if name.endswith(".sh")} & self.gates
        if len(seen) == 1 and not gates and start in self.here and not self.job_names(start):
            return None
        return gates


def proof_plan(jobs, event, files, bench, selected, ci_changes=None, every_proof=False, nested=None):
    """Where darwin and Windows prove their mutations: for each the host it
    leaves proofs to (or "" when it proves everything), the gates that prove
    everything on every host, and a sentence per decision.

    A proof is left to Linux only while nothing in the change could make it
    behave differently on the host that leaves it. Each rule answers a way one
    host's proofs failed alone in upstream's runs:

      - the helper that runs the proofs, the list of host-only proofs, the
        ledger check and this script: every host proves everything;
      - the workflow above `jobs:`, its `plan` job or its `selfhost-proofs`
        job (the check that Linux caught what was left to it), or a workflow
        change whose base cannot be read: every host proves everything;
      - a host's own jobs in the workflow (its runner and toolchain), or
        source whose path names that host's platform: that host proves
        everything;
      - a bench file a gate reads (`GateReads`): that gate proves everything
        on every host, which is where a new or changed proof first runs;
      - a bench file that is here and that nothing is found to name: what
        reads it is unknown, so every host proves everything.

    *nested* is `nested_texts()`, read when a bench file changed.
    """
    nobody = {host: "" for host in DEFERRING_HOSTS}
    if not any(host_jobs[0] in selected for _, host_jobs in DEFERRING_HOSTS.values()):
        return nobody, [], []
    if event not in ("pull_request", "workflow_dispatch"):
        return nobody, [], [f"`{event}` proves every mutation on every host"]
    if every_proof:
        return nobody, [], ["this run was asked to prove every mutation on every host"]
    if files is None:
        return nobody, [], ["the change lists more files than can be read, so every host proves every mutation"]
    if event == "workflow_dispatch" and not files:
        return nobody, [], ["a dispatched run of the default branch proves every mutation on every host"]
    wide = sorted(f for f in files if f in PROOF_MACHINERY)
    if wide:
        return nobody, [], [f"{wide[0]} changed, which runs, lists or checks the proofs or decides this plan, "
                            f"so every host proves every mutation"]
    workflow = any(f.startswith(".github/") for f in files)
    if workflow and ci_changes is None:
        return nobody, [], ["the workflow changed and its base could not be read, "
                            "so every host proves every mutation"]
    rests_on = sorted(ci_changes & PROOF_JOBS) if workflow else []
    if rests_on:
        what = "the workflow above its jobs" if rests_on[0] == "header" else f"the workflow's `{rests_on[0]}` job"
        return nobody, [], [f"{what} changed, which the proofs left to Linux rest on, "
                            f"so every host proves every mutation"]

    source = [f for f in files if f.startswith("src/") and f.endswith((".iyi", ".ir", ".cr"))]
    defer, notes = {}, []
    for host, (_, host_jobs) in DEFERRING_HOSTS.items():
        own_jobs = sorted(set(host_jobs) & ci_changes) if workflow else []
        why = f"the workflow's `{own_jobs[0]}` job changed" if own_jobs else None
        why = why or next((f"{f} is source for that host" for f in source if HOST_SOURCE[host].search(f)), None)
        defer[host] = "" if why else PROVING_HOST
        notes.append(f"{host} proves every mutation, because {why}" if why
                     else f"{host} leaves the proofs Linux can run to {PROVING_HOST}")
    gates, unknown = set(), []
    changed_bench = [f for f in files if f.startswith("bench/") and not is_doc(f)]
    if changed_bench and any(defer.values()):
        reads = GateReads(jobs, bench, nested_texts() if nested is None else nested)
        for f in changed_bench:
            found = reads.reading(f)
            if found is None:
                unknown.append(f)
            else:
                gates |= found
    if unknown:
        return nobody, [], [f"{unknown[0]} changed and no script or job step here names it, so what reads it is "
                            f"unknown and every host proves every mutation"]
    if gates:
        notes.append(f"{len(gates)} gates prove every mutation on every host, because a file they read changed: "
                     f"{' '.join(sorted(gates))}")
    return defer, sorted(gates), notes


def plan(jobs, event, ref, files, bench, ci_jobs=None):
    """The selected job ids and the reason, in one sentence."""
    every = {name for name in jobs if name not in NOT_PLANNED}
    if event == "push" and ref.startswith("refs/tags/editor-v"):
        return {"vscode"}, "an editor client tag publishes the client and nothing else"
    if event in FULL_EVENTS:
        return every, f"`{event}` runs the full set"
    if event != "pull_request":
        sys.exit(f"ci_plan: no tier for the event `{event}`")
    if files is None:
        return every, "the pull request changes more files than the API lists"
    ci_change = touches_ci(files)
    if ci_change and ci_jobs is None:
        return every, "the change is to CI itself, and the base branch's workflow could not be read"

    code_files = [f for f in files if not is_doc(f)]
    selected = {"docs"}
    if ci_change:
        selected |= set(FAST) | ci_jobs
    if any(is_stale(f) for f in files):
        selected |= STALE_JOBS
    if any(f.startswith("editors/vscode/") for f in files):
        selected.add("vscode")
    if not code_files:
        return close_over_needs(jobs, selected), "only docs changed"

    changed_bench = [f for f in code_files if f.startswith("bench/")]
    std_drivers = []
    for path in code_files:
        if path.startswith("src/std/") and path.endswith(".iyi"):
            module = path[len("src/std/"):-len(".iyi")]
            if not module or "/" in module:
                continue
            driver = f"std_{module}_exercise.sh" if module not in ("format", "socket") else f"{module}_exercise.sh"
            if driver in bench:
                std_drivers.append("bench/" + driver)
    helper_changed = any(f.startswith("tools/iyi-fetch/") for f in code_files)
    reach = Reach(jobs, bench) if changed_bench or helper_changed or std_drivers else None
    running = {f: reach.running_jobs(f) for f in changed_bench}
    for found in running.values():
        selected |= found
    if helper_changed:
        selected |= reach.running_jobs("bench/fetch_helper.sh")
    for driver in std_drivers:
        selected |= reach.running_jobs(driver)
    for path in code_files:
        for _, matches, readers in READ_BY:
            if matches(path):
                present = {name for name in readers if name in jobs}
                selected |= present
                if path in running:
                    # Formatting alone does not run a bench file, so an otherwise
                    # unknown bench input still selects the fast tier.
                    running[path] |= present - {"format"}
    selfhost = any(is_selfhost(f) for f in code_files)
    if (all(f.startswith("bench/") or any(matches(f) for matches in PORT_ONLY.values()) for f in code_files)
            and all(running.values())):
        return close_over_needs(jobs, selected), (
            "only the compiler written in iyi, iyi's tests and bench files changed, each read by a job"
        )
    selected |= set(FAST)
    reason = "the fast tier, and the jobs that run a changed bench file"
    if selfhost:
        reason = "the fast tier, the self-host gates, and the jobs that run a changed bench file"
    return close_over_needs(jobs, selected), reason


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME"))
    parser.add_argument("--ref", default=os.environ.get("GITHUB_REF", ""))
    parser.add_argument("--files", nargs="*", help="the changed files, instead of asking the API")
    parser.add_argument("--sha", default=os.environ.get("GITHUB_SHA", ""), help="the commit a scheduled run tests")
    parser.add_argument("--base-workflow", help="the base branch's workflow file, instead of asking the API")
    parser.add_argument("--every-proof", action="store_true",
                        default=os.environ.get("EVERY_PROOF_ON_EVERY_HOST") == "true",
                        help="every host proves every mutation, as a push does")
    args = parser.parse_args()
    if not args.event:
        sys.exit("ci_plan: no event: pass --event or run under GitHub Actions")

    jobs = parse_jobs(WORKFLOW.read_text(encoding="utf-8"))
    missing = [name for name in FAST + sorted(set().union(*HALVES)) if name not in jobs]
    if missing:
        sys.exit(f"ci_plan: FAST or HALVES names jobs the workflow does not have: {', '.join(missing)}")
    missing = [name for name in SELFHOST if name not in jobs]
    if missing:
        sys.exit(f"ci_plan: SELFHOST names jobs the workflow does not have: {', '.join(missing)}")
    missing = sorted({name for _, _, readers in READ_BY for name in readers if name not in jobs})
    if missing:
        sys.exit(f"ci_plan: READ_BY names jobs the workflow does not have: {', '.join(missing)}")
    # `result` is the one check a ruleset requires, so a job it does not
    # need could fail and still let a change through.
    unread = sorted(set(jobs) - NOT_PLANNED - set(jobs["result"]["needs"]))
    if unread:
        sys.exit(f"ci_plan: `result` does not need {', '.join(unread)}")

    files = args.files
    if files is None and args.event == "pull_request":
        files = pull_request_files(os.environ["GITHUB_EVENT_PATH"], os.environ["GITHUB_TOKEN"],
                                   os.environ["GITHUB_REPOSITORY"])

    ci_jobs = None
    base_text = None
    if args.event == "pull_request" and files is not None and touches_ci(files):
        if args.base_workflow:
            base_text = Path(args.base_workflow).read_text(encoding="utf-8")
        else:
            base_text = base_workflow(os.environ.get("GITHUB_EVENT_PATH"), os.environ.get("GITHUB_TOKEN"),
                                      os.environ.get("GITHUB_REPOSITORY"))
        ci_jobs = changed_ci_jobs(jobs, base_text)

    bench = bench_texts()
    selected, reason = plan(jobs, args.event, args.ref, files, bench, ci_jobs)
    if ci_jobs is not None:
        reason += f"; {len(ci_jobs)} jobs differ from the base branch's workflow"
    if args.event == "schedule":
        try:
            bookkeeping = {job_title("plan", jobs), job_title("result", jobs)}
            passed = full_set_passed(args.sha, os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY"], bookkeeping)
        except (KeyError, OSError, ValueError) as error:
            passed = None
            print(f"ci_plan: could not ask whether {args.sha[:9]} passed already ({error}), so it runs")
        if passed is not None:
            age = datetime.now(timezone.utc) - passed
            if age < RECHECK_AFTER:
                hours = int(age.total_seconds() // 3600)
                selected, reason = set(), (f"{args.sha[:9]} passed the full set on master {hours} hours ago, "
                                           f"and a nightly run of it waits until that is {RECHECK_AFTER.days} days")
    ordered = sorted(selected)
    print(f"{reason}: {len(ordered)} of {len(jobs) - len(NOT_PLANNED)} jobs")
    for name in ordered:
        print(f"  {name}")
    skipped = sorted(set(jobs) - selected - NOT_PLANNED)
    if skipped:
        print(f"skipped: {', '.join(skipped)}")

    # A dispatched run has no pull request to list its files: its commit is
    # compared with the default branch, unless the files were handed in.
    proof_files = files
    if args.event == "workflow_dispatch" and not args.every_proof:
        if args.files is not None:
            base_text = Path(args.base_workflow).read_text(encoding="utf-8") if args.base_workflow else None
        else:
            repository, token = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN")
            proof_files, parted_at = (branch_changes(repository, token, args.sha)
                                      if repository and token and args.sha else (None, None))
            base_text = workflow_at(parted_at, token, repository)
    defer, proving_gates, notes = proof_plan(
        jobs, args.event, proof_files, bench, selected,
        workflow_changes(jobs, base_text, WORKFLOW.read_text(encoding="utf-8")), args.every_proof)
    for note in notes:
        print(f"proofs: {note}")

    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as f:
            f.write(f"jobs={json.dumps(ordered)}\n")
            for host, (name, _) in DEFERRING_HOSTS.items():
                f.write(f"{name}={defer[host]}\n")
            f.write(f"mutation_prove_here={' '.join(proving_gates)}\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(f"**{reason}**: {len(ordered)} jobs\n\n")
            f.write("".join(f"- `{name}`\n" for name in ordered))
            if skipped:
                f.write(f"\nSkipped: {', '.join(f'`{n}`' for n in skipped)}\n")


if __name__ == "__main__":
    main()
