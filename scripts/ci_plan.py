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
"""
import argparse
import fnmatch
import http.client
import itertools
import json
import os
import subprocess
import string
import re
import sys
import time
import urllib.error
import urllib.parse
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

# The jobs a pull request runs whatever it touches. `docs` and `vscode` take
# seconds; the rest are the Linux build and what it feeds that finishes within
# the compiler specs' twenty-odd minutes.
FAST = ["build", "format", "iyi", "stale-rg3", "compiler-specs", "stdlib-specs", "targets",
        "cross-objects", "cross-run", "windows-probe", "windows-collector",
        "windows-runtime", "docs", "vscode"]

# The self-host gates compile and check the compiler written in iyi
# (`src/compiler/`), and the bench files and fixtures they read. A change to
# any of those selects all four host jobs and the Linux oracle producer.
SELFHOST = ["selfhost", "selfhost-ir-oracle", "selfhost-darwin", "selfhost-windows", "selfhost-linux-arm64"]

# Selecting the Windows shards used to select the Linux shards through `needs`.
# Keep that coverage without making Windows wait for the shards, and select
# the oracle whenever the Linux shards are selected.
SELECT_WITH = {"selfhost-windows": ["selfhost"], "selfhost": ["selfhost-ir-oracle"]}

# These paths do not reach the fast-tier jobs beyond the formatter and docs.
# The planner exercise checks that declaration against the jobs and scripts.
PORT_ONLY = {
    "the compiler written in iyi": lambda p: p.startswith("src/compiler/") and p.endswith((".iyi", ".ir")),
    "iyi's own tests": lambda p: p.startswith("test/"),
}

# The conservative reach scan also reaches doc_numbers.py from Windows measurements.
PORT_READERS = set(SELFHOST) | {"format", "docs", "windows-gates"}
# measured_numbers.py reads these on Windows as well as in the docs job.
UNCLASSIFIED_DOCS = {"AI_FIRST.md", "BENCHMARKS.md", "GC_DESIGN.md", "SPEC.md"}

# These jobs read paths beyond the bench scripts their steps reach.
READ_BY = [
    ("a .cr or .iyi file, which the formatter checks", lambda p: p.endswith((".cr", ".iyi")), ["format"]),
    ("the compiler written in iyi", PORT_ONLY["the compiler written in iyi"], SELFHOST),
    ("a self-host path, read by the self-host gates", lambda p: is_selfhost(p), SELFHOST),
    ("this script, which bench/selfhost_formatter_exercise.sh imports", lambda p: p == "scripts/ci_plan.py", SELFHOST),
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


def observe_rate(quota, headers):
    """Keep the lowest trusted baseline rate remainder, or mark it unknown."""
    if quota is None or quota.get("unknown"):
        return
    value = headers.get("X-RateLimit-Remaining")
    if headers.get("Retry-After") is not None or value is None or not re.fullmatch(r"\d+", str(value)):
        quota.update(unknown=True, remaining=None)
    else:
        value = int(value)
        quota["remaining"] = min(quota.get("remaining", value), value)


def pull_request_files(event_path, token, repository, quota=None):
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
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                observe_rate(quota, response.headers)
                batch = json.load(response)
            if (not isinstance(batch, list) or any(
                    not isinstance(entry, dict) or not isinstance(entry.get("filename"), str)
                    or ("previous_filename" in entry and not isinstance(entry["previous_filename"], str))
                    for entry in batch)):
                raise ValueError("invalid pull request files page")
        except (http.client.HTTPException, OSError, TypeError, ValueError):
            if quota is not None:
                quota.update(unknown=True, remaining=None)
            raise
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
        nested = None
        if len(parts) == 2 and parts[1] in self.bench:
            start = {parts[1]}
        else:
            directory = re.compile(
                rf"(?<![A-Za-z0-9_])bench[/\\]{re.escape(parts[1])}(?![A-Za-z0-9_.-])"
                r"(?:[/\\]([A-Za-z0-9_*${}./\\-]+))?"
            )
            rest = "/".join(parts[2:])
            from_parts = re.compile(
                rf"""(?:__file__|["']bench["'])[^\n]*["']{re.escape(parts[1])}["']"""
            )

            def nested(text):
                if from_parts.search(text):
                    return True
                for match in directory.finditer(text):
                    token = match.group(1)
                    if token is None:
                        return True
                    pattern = VARIABLE.sub("*", token.replace("\\", "/"))
                    if fnmatch.fnmatchcase(rest, pattern) or fnmatch.fnmatchcase(parts[2], pattern):
                        return True
                return False

            start = {name for name, text in self.scripts.items() if nested(text)}
        reached = set(start)
        pending = list(start)
        while pending:
            for caller in self.called_by.get(pending.pop(), ()):
                if caller not in reached:
                    reached.add(caller)
                    pending.append(caller)
        return {name for name, files in self.job_files.items()
                if files & reached or (nested is not None and nested(self.jobs[name]))}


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


def producer_map(jobs):
    """Map each producer to the jobs that consume its current-run result."""
    producers = {}
    for consumer, job in jobs.items():
        if consumer in NOT_PLANNED:
            continue
        for producer in job["needs"]:
            if producer not in NOT_PLANNED:
                producers.setdefault(producer, set()).add(consumer)
    return producers


def remembered_reach(jobs, bench, paths, reach=None):
    """Return jobs whose inputs or transitive producers are changed by paths."""
    every = set(jobs) - NOT_PLANNED
    selected = set()
    for path in paths:
        if path in UNCLASSIFIED_DOCS or path.rsplit("/", 1)[-1] == ".gitattributes":
            return every
        if any(matches(path) for matches in PORT_ONLY.values()):
            affected = set(PORT_READERS)
        elif is_doc(path) and not path.startswith(("src/", "bench/")):
            affected = {"docs"}
            if path.startswith("editors/vscode/"):
                affected.add("vscode")
        elif path.startswith("bench/"):
            if reach is None:
                reach = Reach(jobs, bench)
            affected = reach.running_jobs(path)
            for _, matches, readers in READ_BY:
                if matches(path):
                    affected.update(readers)
            if not affected:
                return every
        else:
            return every
        selected.update(affected)
        if is_stale(path):
            selected.update(STALE_JOBS)
    selected &= every
    producers = producer_map(jobs)
    pending = list(selected)
    while pending:
        for consumer in producers.get(pending.pop(), set()) - selected:
            selected.add(consumer)
            pending.append(consumer)
    return selected


def touches_ci(files):
    return any(f.startswith(".github/") or f == "scripts/ci_plan.py" for f in files)


def base_workflow(event_path, token, repository, quota=None):
    """The workflow as the pull request's base commit has it, or None."""
    if not (event_path and token and repository):
        return None
    try:
        with open(event_path, encoding="utf-8") as f:
            base = json.load(f)["pull_request"]["base"]["sha"]
    except (KeyError, OSError, ValueError):
        return None
    url = f"https://api.github.com/repos/{repository}/contents/.github/workflows/iyi.yml?ref={base}"
    request = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.raw+json",
    })
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            observe_rate(quota, response.headers)
            return response.read().decode("utf-8")
    except (http.client.HTTPException, OSError, UnicodeDecodeError):
        if quota is not None:
            quota.update(unknown=True, remaining=None)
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


def plan(jobs, event, ref, files, bench, ci_jobs=None, reach=None):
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
    if (changed_bench or helper_changed or std_drivers) and reach is None:
        reach = Reach(jobs, bench)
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


# A pass record identifies the checkout, never a prior verdict or its carries.
PASS_MARKER = "CI_PASS_SOURCE_V1="
PASS_LIMIT = 2048
LOG_LIMIT = 512 * 1024
PASS_PATH = ".github/workflows/iyi.yml"
PASS_CONFIG = ("darwin_runner", "darwin_debug_runner", "selfhost_lanes", "selfhost_lanes_darwin")
PASS_FIELDS = {
    "repository_id", "workflow_path", "run_id", "run_attempt", "event", "pr_number",
    "merge_ref", "head_repository_id", "head_ref", "base_ref", "base_sha", "head_sha",
    "merge_sha", "tree_sha", *PASS_CONFIG,
}
SHARDED_PASSES = {"selfhost", "selfhost-darwin", "selfhost-windows"}
MATRIX_PASSES = {
    "stale-rg3": {"target": ["x86_64-linux-gnu", "aarch64-linux-gnu", "aarch64-darwin",
                              "x86_64-windows-msvc"], "observe": ["0", "1"]},
    "lsp-positions": {"shard": ["1", "2", "3", "4", "5"]},
    "std-siblings": {"shard": ["1", "2", "3", "4"]},
    "darwin-std-siblings": {"shard": ["1", "2", "3", "4"]},
    "windows-std-siblings": {"shard": ["1", "2", "3", "4"]},
    **{name: {"shard": [str(n) for n in range(1, 10)]} for name in SHARDED_PASSES},
}
SHA = re.compile(r"^[0-9a-f]{40}$")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
LOG_PREFIX = re.compile(r"^\ufeff?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z ")


class PassError(Exception):
    """A reason an earlier run cannot prove a pass."""


class PassFatal(PassError):
    """A lookup failure that discards even previously found credits."""


def _positive_int(value):
    return type(value) is int and value > 0


def _sha(value):
    return isinstance(value, str) and SHA.fullmatch(value) is not None


def _time(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z", value):
        raise PassError("invalid-time")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise PassError("invalid-time") from error


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _validate_record(record):
    if not isinstance(record, dict) or set(record) != PASS_FIELDS:
        raise PassError("record-fields")
    if any(not _positive_int(record[k]) for k in
           ("repository_id", "run_id", "run_attempt", "pr_number", "head_repository_id")):
        raise PassError("record-id")
    if record["run_attempt"] != 1 or record["event"] != "pull_request":
        raise PassError("record-attempt")
    if record["workflow_path"] != PASS_PATH or record["base_ref"] != "master":
        raise PassError("record-workflow")
    if record["merge_ref"] != f"refs/pull/{record['pr_number']}/merge":
        raise PassError("record-ref")
    if not isinstance(record["head_ref"], str) or not record["head_ref"] or len(record["head_ref"]) > 255:
        raise PassError("record-head-ref")
    if any(not _sha(record[k]) for k in ("base_sha", "head_sha", "merge_sha", "tree_sha")):
        raise PassError("record-sha")
    if any(not isinstance(record[k], str) or not record[k] or len(record[k]) > 256 for k in PASS_CONFIG):
        raise PassError("record-config")
    return record


def encode_pass_record(record):
    """Return the single bounded log line for a validated execution record."""
    _validate_record(record)
    line = PASS_MARKER + json.dumps(record, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
    if len(line.encode("ascii")) > PASS_LIMIT:
        raise PassError("record-too-large")
    return line


def parse_pass_record(log):
    """Read exactly one bounded, timestamped or bare record from plan output."""
    if not isinstance(log, bytes) or len(log) > LOG_LIMIT:
        raise PassError("log-too-large")
    try:
        text = log.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise PassError("log-encoding") from error
    found = []
    for line in text.splitlines():
        line = ANSI.sub("", line)
        line = LOG_PREFIX.sub("", line)
        if line.startswith(PASS_MARKER):
            found.append(line)
    if len(found) != 1 or len(found[0].encode("utf-8")) > PASS_LIMIT:
        raise PassError("record-count-or-size")
    try:
        value = json.loads(found[0][len(PASS_MARKER):], object_pairs_hook=_unique_object,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("constant")))
    except (ValueError, TypeError) as error:
        raise PassError("record-json") from error
    return _validate_record(value)


class PassGit:
    """Git object reads share the lookup deadline and never run tree programs."""

    def __init__(self, directory, deadline):
        self.directory = str(directory)
        self.deadline = deadline
        self.first_parents = {}
        self.environment = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1",
                                GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                                GIT_OPTIONAL_LOCKS="0")

    def run(self, *args, allow_failure=False):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise PassFatal("deadline")
        try:
            result = subprocess.run(["git", "-C", self.directory, *args], capture_output=True,
                                    env=self.environment, timeout=remaining)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise PassFatal("git-timeout-or-error") from error
        if result.returncode and not allow_failure:
            raise PassError("git-error")
        return result

    def text(self, *args):
        try:
            return self.run(*args).stdout.decode("ascii", "strict").strip()
        except UnicodeDecodeError as error:
            raise PassError("git-output") from error

    def checkout(self, merge, base, head):
        if self.text("rev-parse", "--verify", "HEAD") != merge:
            raise PassError("checkout-sha")
        lines = self.run("cat-file", "-p", merge).stdout.split(b"\n\n", 1)[0].splitlines()
        tree = [line[5:].decode("ascii") for line in lines if line.startswith(b"tree ")]
        parents = [line[7:].decode("ascii") for line in lines if line.startswith(b"parent ")]
        if len(tree) != 1 or not _sha(tree[0]) or parents != [base, head]:
            raise PassError("checkout-parents")
        return tree[0]

    def deepen(self, merge):
        shallow = self.text("rev-parse", "--is-shallow-repository")
        if shallow == "true":
            self.run("fetch", "--unshallow", "--no-tags", "--no-recurse-submodules",
                     "--filter=blob:none", "origin", merge)
        elif shallow != "false":
            raise PassError("shallow-state")

    def ancestor(self, old, new):
        result = self.run("merge-base", "--is-ancestor", old, new, allow_failure=True)
        if result.returncode not in (0, 1):
            raise PassError("ancestry-unavailable")
        return result.returncode == 0

    def protected(self, revision):
        tree = self.run("ls-tree", "-r", "-z", "--full-tree", revision).stdout
        entries = []
        for entry in tree.split(b"\0"):
            if not entry:
                continue
            path = entry.split(b"\t", 1)[-1]
            if (path.startswith(b".github/") or path == b"scripts/ci_plan.py"
                    or path.rsplit(b"/", 1)[-1] == b".gitattributes"):
                entries.append(entry)
        return b"\0".join(entries) + (b"\0" if entries else b"")

    def protected_agree(self, base, head, anchor):
        bases = self.text("merge-base", "--all", base, head).splitlines()
        if len(bases) != 1 or not _sha(bases[0]):
            raise PassError("ambiguous-merge-base")
        if any(self.protected(rev) != anchor for rev in (bases[0], base, head)):
            raise PassError("protected-change")

    def source_tree(self, record, current_base, anchor):
        if current_base not in self.first_parents:
            self.first_parents[current_base] = set(self.text("rev-list", "--first-parent", current_base).splitlines())
        if record["base_sha"] not in self.first_parents[current_base]:
            raise PassError("base-not-first-parent")
        self.protected_agree(record["base_sha"], record["head_sha"], anchor)
        if self.protected(record["base_sha"]) != anchor:
            raise PassError("protected-source-base")
        merge = record["merge_sha"]
        exists = self.run("cat-file", "-e", f"{merge}^{{commit}}", allow_failure=True).returncode == 0
        if exists:
            raw = self.run("cat-file", "-p", merge).stdout.split(b"\n\n", 1)[0].splitlines()
            trees = [line[5:].decode("ascii") for line in raw if line.startswith(b"tree ")]
            parents = [line[7:].decode("ascii") for line in raw if line.startswith(b"parent ")]
            if parents != [record["base_sha"], record["head_sha"]] or trees != [record["tree_sha"]]:
                raise PassError("source-merge-parents")
            tree = trees[0]
        else:
            result = self.run("merge-tree", "--write-tree", record["base_sha"], record["head_sha"])
            try:
                tree = result.stdout.decode("ascii", "strict").strip()
            except UnicodeDecodeError as error:
                raise PassError("source-tree") from error
            if not _sha(tree) or tree != record["tree_sha"]:
                raise PassError("source-tree")
        if self.protected(tree) != anchor:
            raise PassError("protected-source-tree")
        return tree

    def changed(self, old, new):
        raw = self.run("diff", "--no-ext-diff", "--no-renames", "--name-status", "-z",
                       old, new, "--").stdout
        if not raw:
            return []
        pieces = raw.split(b"\0")
        if pieces.pop() != b"" or len(pieces) % 2:
            raise PassError("diff-shape")
        changes = []
        try:
            for status, path in zip(pieces[::2], pieces[1::2]):
                if status not in (b"A", b"D", b"M", b"T") or not path:
                    raise PassError("diff-status")
                changes.append((status.decode("ascii"), path.decode("utf-8", "strict")))
        except UnicodeDecodeError as error:
            raise PassError("diff-encoding") from error
        return changes


def pass_record(event, context, config, directory=ROOT, deadline=None):
    """Identify the actual merge checkout for a first-attempt PR plan job.

    `context` has repository_id, event_name, ref, sha, run_id and run_attempt.
    `config` holds the four effective runner and lane strings in PASS_CONFIG.
    Raise PassError when the checkout cannot be recorded.
    """
    try:
        pr = event["pull_request"]
        record = {
            "repository_id": context["repository_id"], "workflow_path": PASS_PATH,
            "run_id": context["run_id"], "run_attempt": context["run_attempt"],
            "event": context["event_name"], "pr_number": pr["number"], "merge_ref": context["ref"],
            "head_repository_id": pr["head"]["repo"]["id"], "head_ref": pr["head"]["ref"],
            "base_ref": pr["base"]["ref"], "base_sha": pr["base"]["sha"], "head_sha": pr["head"]["sha"],
            "merge_sha": context["sha"], "tree_sha": "0" * 40,
            **{key: config[key] for key in PASS_CONFIG},
        }
        if (event["repository"]["id"] != context["repository_id"]
                or pr["base"]["repo"]["id"] != context["repository_id"]
                or event["number"] != pr["number"] or event["action"] not in ("opened", "reopened", "synchronize")
                or context["workflow_path"] != PASS_PATH):
            raise PassError("event-repository-or-action")
        if event["action"] == "synchronize" and event.get("after") != record["head_sha"]:
            raise PassError("event-head")
        _validate_record(record)
        git = PassGit(directory, deadline if deadline is not None else time.monotonic() + 20)
        record["tree_sha"] = git.checkout(record["merge_sha"], record["base_sha"], record["head_sha"])
        encode_pass_record(record)
        return record
    except (KeyError, TypeError, UnicodeDecodeError) as error:
        raise PassError("event-fields") from error


def proof_units(baseline):
    return {f"{name}[{shard}/9]" if name in SHARDED_PASSES else name
            for name in baseline - NOT_PLANNED
            for shard in (range(1, 10) if name in SHARDED_PASSES else (None,))}


def pass_job_names(jobs):
    """Map every supported exact Actions display name to its proof unit."""
    names, expected, templates = {}, {}, {}
    for name in jobs:
        title = job_title(name, jobs)
        axes = MATRIX_PASSES.get(name)
        block = jobs[name]["text"]
        if axes is None:
            if re.search(r"^      matrix:\s*$", block, re.M) or "${{ matrix." in title:
                raise PassError("unknown-matrix")
            variations = [({}, title)]
        else:
            matrix = re.search(r"^      matrix:\s*\n((?:        [^\n]*\n?)+)", block, re.M)
            if not matrix:
                raise PassError("matrix-missing")
            declared = {}
            lines = matrix.group(1).splitlines()
            dynamic = (f"        shard: ${{{{ fromJSON(needs.plan.outputs.{SHARD_OUTPUTS[name]}) }}}}"
                       if name in SHARDED_PASSES else None)
            if dynamic is not None and lines == [dynamic]:
                declared = {"shard": [str(n) for n in range(1, 10)]}
            else:
                for line in lines:
                    match = re.fullmatch(r"        ([A-Za-z_][A-Za-z0-9_]*):\s*\[([^\]]*)\]\s*", line)
                    if not match:
                        raise PassError("matrix-clause")
                    axis, values = match.groups()
                    if axis in declared:
                        raise PassError("matrix-duplicate-axis")
                    declared[axis] = [v.strip().strip("'\"") for v in values.split(",")]
            if declared != axes:
                raise PassError("matrix-axes")
            variables = re.findall(r"\$\{\{\s*matrix\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}", title)
            if set(variables) != set(axes) or len(variables) != len(axes):
                raise PassError("matrix-name")
            variations = []
            for combination in itertools.product(*(axes[key] for key in axes)):
                values = dict(zip(axes, combination))
                expanded = re.sub(r"\$\{\{\s*matrix\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}",
                                  lambda match: values[match.group(1)], title)
                variations.append((values, expanded))
            templates[title] = name
        for values, display in variations:
            unit = f"{name}[{values['shard']}/9]" if name in SHARDED_PASSES else name
            if display in names:
                raise PassError("duplicate-display-name")
            names[display] = unit
            expected.setdefault(unit, set()).add(display)
    if len(templates) != len(MATRIX_PASSES):
        raise PassError("matrix-template")
    return names, expected, templates


class _PassRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, deadline):
        self.deadline = deadline
        self.headers = None

    def redirect_request(self, request, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise PassError("log-redirect")
        self.headers = headers
        return super().redirect_request(request, fp, code, msg, headers, newurl)

    def http_error_302(self, request, fp, code, msg, headers):
        location = headers.get("location") or headers.get("uri")
        if not location:
            return None
        location = urllib.parse.quote(location, encoding="iso-8859-1", safe=string.punctuation)
        newurl = urllib.parse.urljoin(request.full_url, location)
        redirected = self.redirect_request(request, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        visited = getattr(request, "redirect_dict", {})
        if visited.get(newurl, 0) >= self.max_repeats or len(visited) >= self.max_redirections:
            raise urllib.error.HTTPError(request.full_url, code, self.inf_msg + msg, headers, fp)
        visited[newurl] = visited.get(newurl, 0) + 1
        redirected.redirect_dict = visited
        fp.close()
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise PassFatal("deadline")
        return self.parent.open(redirected, timeout=remaining)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


class PassTransport:
    """GitHub REST transport; a signed log redirect never receives the token."""

    def __init__(self, token):
        self.token = token

    def get(self, url, timeout, limit):
        deadline = time.monotonic() + timeout
        redirect = _PassRedirect(deadline)
        request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
        request.add_unredirected_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.build_opener(redirect).open(request, timeout=timeout) as response:
                chunks, size = [], 0
                reader = getattr(response, "read1", response.read)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise PassFatal("deadline")
                    raw = getattr(getattr(response, "fp", None), "raw", None)
                    sock = getattr(raw, "_sock", None)
                    if sock is not None:
                        sock.settimeout(remaining)
                    chunk = reader(min(65536, limit + 1 - size))
                    if not chunk:
                        if getattr(response, "length", None) not in (None, 0):
                            raise http.client.IncompleteRead(b"".join(chunks), response.length)
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > limit:
                        raise PassError("response-too-large")
                if time.monotonic() >= deadline:
                    raise PassFatal("deadline")
                return b"".join(chunks), redirect.headers if redirect.headers is not None else response.headers
        except TimeoutError as error:
            raise PassFatal("deadline") from error


class PassLookup:
    def __init__(self, transport, deadline, budget, remaining):
        self.transport, self.deadline, self.budget = transport, deadline, budget
        self.remaining, self.requests = remaining, 0

    def get(self, url, limit=4 * 1024 * 1024):
        seconds = self.deadline - time.monotonic()
        if seconds <= 0:
            raise PassFatal("deadline")
        if self.requests >= self.budget:
            raise PassFatal("request-budget")
        if type(self.remaining) is not int or self.remaining <= 100:
            raise PassFatal("rate-reserve")
        self.requests += 1
        try:
            body, headers = self.transport.get(url, min(4, seconds), limit)
        except urllib.error.HTTPError as error:
            raise PassFatal(f"http-{error.code}") from error
        except PassFatal:
            raise
        except PassError as error:
            raise PassFatal(str(error)) from error
        except Exception as error:
            raise PassFatal("http-timeout-or-error") from error
        if self.deadline <= time.monotonic():
            raise PassFatal("deadline")
        if not isinstance(body, bytes) or len(body) > limit or not hasattr(headers, "get"):
            raise PassFatal("response-shape")
        if headers.get("Retry-After") is not None:
            raise PassFatal("retry-after")
        try:
            value = headers.get("X-RateLimit-Remaining")
            if value is None or not re.fullmatch(r"\d+", str(value)):
                raise ValueError("missing rate")
            self.remaining = int(value)
        except (TypeError, ValueError) as error:
            raise PassFatal("rate-unknown") from error
        if self.remaining < 100:
            raise PassFatal("rate-reserve")
        return body

    def json(self, url):
        body = self.get(url)
        try:
            return json.loads(body.decode("utf-8", "strict"), object_pairs_hook=_unique_object,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError("constant")))
        except (UnicodeDecodeError, ValueError) as error:
            raise PassFatal("response-json") from error


def _job_rows(lookup, actions, run, cutoff, names, templates):
    rows = []
    total = None
    for page in (1, 2):
        data = lookup.json(f"{actions}/runs/{run['id']}/jobs?filter=all&per_page=100&page={page}")
        if not isinstance(data, dict) or type(data.get("total_count")) is not int or not isinstance(data.get("jobs"), list):
            raise PassFatal("jobs-page-shape")
        if total is None:
            total = data["total_count"]
        if data["total_count"] != total or total < 0 or total > 200:
            raise PassError("jobs-incomplete")
        batch = data["jobs"]
        if len(batch) != min(100, max(0, total - len(rows))):
            raise PassError("jobs-incomplete")
        rows.extend(batch)
        if len(rows) == total:
            break
    if len(rows) != total:
        raise PassError("jobs-incomplete")
    seen_ids, seen_names, by_name, template_jobs, failures = set(), set(), {}, set(), set()
    for row in rows:
        if not isinstance(row, dict) or not _positive_int(row.get("id")):
            raise PassError("job-row")
        attempt = row.get("run_attempt")
        if (row["id"] in seen_ids or row.get("run_id") != run["id"]
                or not _positive_int(attempt) or attempt > run["run_attempt"]):
            raise PassError("job-identity")
        seen_ids.add(row["id"])
        if row.get("head_sha") != run["head_sha"] or not isinstance(row.get("name"), str):
            raise PassError("job-head")
        display = row["name"]
        key = (attempt, display)
        if key in seen_names:
            raise PassError("unknown-or-duplicate-job")
        seen_names.add(key)
        if not isinstance(row.get("steps"), list):
            raise PassError("job-steps")
        if display in templates:
            template = templates[display]
            if row.get("conclusion") in ("failure", "timed_out"):
                failures.update(unit for unit in names.values() if unit.split("[", 1)[0] == template)
            elif (row.get("status"), row.get("conclusion")) not in (
                    ("completed", "skipped"), ("queued", None), ("in_progress", None)):
                raise PassError("matrix-template-row")
            template_jobs.add((attempt, template))
            continue
        if display not in names:
            raise PassError("unknown-or-duplicate-job")
        if row.get("conclusion") in ("failure", "timed_out"):
            failures.add(names[display])
        if attempt == 1:
            by_name[display] = row
    for attempt, display in seen_names:
        if display in names and (attempt, names[display].split("[", 1)[0]) in template_jobs:
            raise PassError("mixed-matrix-template")
    return by_name, failures


def _row_outcome(row, cutoff):
    if row is None:
        return "missing"
    if row.get("status") != "completed":
        return "unknown"
    conclusion = row.get("conclusion")
    if conclusion in ("skipped", "cancelled"):
        return conclusion
    if conclusion not in ("success", "failure", "timed_out"):
        return "unknown"
    try:
        start, end = _time(row.get("started_at")), _time(row.get("completed_at"))
    except PassError:
        return "unknown"
    if start > end:
        return "unknown"
    if end >= cutoff:
        return "after-cutoff"
    return conclusion


def _compatible_config(unit, jobs, current, source):
    name = unit.split("[", 1)[0]
    text = jobs[name]["text"]
    fields = set()
    if "needs.plan.outputs.darwin_runner" in text:
        fields.add("darwin_runner")
    if "needs.plan.outputs.darwin_debug_runner" in text:
        fields.add("darwin_debug_runner")
    if name in ("selfhost", "selfhost-windows"):
        fields.add("selfhost_lanes")
    if name == "selfhost-darwin":
        fields.add("selfhost_lanes_darwin")
    return all(current[k] == source[k] for k in fields)


def _same_pr_metadata(run, current, record, cutoff):
    if not isinstance(run, dict) or not _positive_int(run.get("id")):
        raise PassFatal("run-row")
    try:
        number, attempt, created = run["run_number"], run["run_attempt"], _time(run["created_at"])
        workflow_id, path, event = run["workflow_id"], run["path"], run["event"]
        repository_id, head_repository_id = run["repository"]["id"], run["head_repository"]["id"]
        branch, head, status, associations = run["head_branch"], run["head_sha"], run["status"], run["pull_requests"]
    except (KeyError, TypeError, PassError) as error:
        raise PassFatal("run-row-fields") from error
    if (not _positive_int(number) or not _positive_int(attempt) or not _positive_int(workflow_id)
            or not _positive_int(repository_id) or not _positive_int(head_repository_id)
            or not isinstance(branch, str) or not _sha(head) or not isinstance(associations, list)
            or not isinstance(status, str)):
        raise PassFatal("run-row-fields")
    if (run["id"] == record["run_id"] or number >= current["run_number"] or created > cutoff
            or cutoff - created >= RECHECK_AFTER
            or event != "pull_request" or workflow_id != current["workflow_id"] or path != PASS_PATH
            or repository_id != record["repository_id"] or head_repository_id != record["head_repository_id"]
            or branch != record["head_ref"]):
        return False
    if associations:
        if len(associations) != 1 or not isinstance(associations[0], dict) or not _positive_int(associations[0].get("number")):
            raise PassError("run-pr-association")
        if associations[0]["number"] != record["pr_number"]:
            return False
    return True


def _source_metadata(run, current, record, cutoff):
    return (_same_pr_metadata(run, current, record, cutoff)
            and run["run_attempt"] == 1 and run["status"] == "completed"
            and _time(run["created_at"]) < cutoff)


def _source_record_matches(source, current, run):
    for field in ("repository_id", "workflow_path", "event", "pr_number", "merge_ref",
                  "head_repository_id", "head_ref", "base_ref"):
        if source[field] != current[field]:
            return False
    return source["run_id"] == run["id"] and source["run_attempt"] == 1 and source["head_sha"] == run["head_sha"]


def remembered_passes(baseline, jobs, bench, event, context, config, transport, remaining,
                      directory=ROOT, request_budget=14, deadline_seconds=20):
    """Find original passes for units in `baseline`, without changing the plan.

    `context` also includes repository (owner/name) and workflow_path. `remaining`
    is the least rate-limit remainder observed by the baseline API calls, or
    None when it is unknown. `transport.get(url, timeout, limit)` returns bytes
    and response headers. Each unit has either evidence (run_id, attempt,
    head_sha, merge_sha, tree_sha, base_sha, jobs) or a reason it must run.
    The result also has `requests` and `stop_reason`.
    """
    units = proof_units(set(baseline))
    result = {unit: {"reason": "no-pass"} for unit in sorted(units)}
    deadline = time.monotonic() + min(20, max(0, deadline_seconds))
    lookup = PassLookup(transport, deadline, min(14, max(0, request_budget)), remaining)

    def done(reason, discard=False):
        if discard:
            for unit in result:
                result[unit] = {"reason": reason}
        return {"units": result, "requests": lookup.requests, "stop_reason": reason}

    try:
        if not units:
            return done("no-units")
        if event.get("action") != "synchronize" or context.get("run_attempt") != 1:
            return done("ineligible-event", True)
        if (context.get("workflow_path") != PASS_PATH or not isinstance(context.get("repository"), str)
                or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", context["repository"])
                or event.get("repository", {}).get("full_name") != context["repository"]):
            return done("ineligible-context", True)
        before, after = event.get("before"), event.get("after")
        if not _sha(before) or not _sha(after) or before == after:
            return done("missing-forward-push", True)
        current_record = pass_record(event, context, config, directory, deadline)
        if after != current_record["head_sha"]:
            return done("event-head", True)
        if type(remaining) is not int or remaining <= 100:
            return done("rate-reserve", True)
        if lookup.budget == 0:
            return done("request-budget", True)
        names, expected, templates = pass_job_names(jobs)
        if not units <= expected.keys():
            return done("job-mapping", True)
        git = PassGit(directory, deadline)
        def current_anchor():
            if not git.ancestor(before, after):
                raise PassError("non-forward-push")
            anchor = git.protected(current_record["base_sha"])
            paths = [entry.split(b"\t", 1)[-1] for entry in anchor.split(b"\0") if entry]
            if b"scripts/ci_plan.py" not in paths or not any(path.startswith(b".github/") for path in paths):
                raise PassError("protected-anchor-missing")
            git.protected_agree(current_record["base_sha"], current_record["head_sha"], anchor)
            if git.protected(current_record["tree_sha"]) != anchor:
                raise PassError("protected-current-tree")
            return anchor

        shallow = git.text("rev-parse", "--is-shallow-repository")
        if shallow not in ("true", "false"):
            raise PassError("shallow-state")
        anchor = current_anchor() if shallow == "false" else None
        actions = f"https://api.github.com/repos/{context['repository']}/actions"
        current = lookup.json(f"{actions}/runs/{current_record['run_id']}")
        if not isinstance(current, dict):
            raise PassFatal("current-run-shape")
        try:
            cutoff = _time(current["created_at"])
            associations = current["pull_requests"]
            if not isinstance(associations, list):
                raise PassFatal("current-run-associations")
            same_pr = (not associations or
                       (len(associations) == 1 and isinstance(associations[0], dict)
                        and associations[0].get("number") == current_record["pr_number"]))
            current_ok = (
                current["id"] == current_record["run_id"] and current["run_attempt"] == 1
                and _positive_int(current["run_number"]) and current["run_number"] == context["run_number"]
                and _positive_int(current["workflow_id"])
                and current["path"] == PASS_PATH and current["event"] == "pull_request"
                and current["head_sha"] == current_record["head_sha"]
                and current["head_branch"] == current_record["head_ref"]
                and current["repository"]["id"] == current_record["repository_id"]
                and same_pr
                and current["head_repository"]["id"] == current_record["head_repository_id"]
            )
        except (KeyError, TypeError, PassError) as error:
            raise PassFatal("current-run-fields") from error
        if not current_ok:
            return done("current-run-mismatch", True)
        query = urllib.parse.urlencode({
            "event": "pull_request", "branch": current_record["head_ref"],
            "created": f"{(cutoff - RECHECK_AFTER).date()}..{cutoff.date()}", "per_page": 30,
        })
        history = lookup.json(f"{actions}/workflows/{current['workflow_id']}/runs?{query}")
        if (not isinstance(history, dict) or type(history.get("total_count")) is not int
                or not isinstance(history.get("workflow_runs"), list) or history["total_count"] < 0
                or len(history["workflow_runs"]) != min(30, history["total_count"])):
            raise PassFatal("history-shape")
        runs = history["workflow_runs"]
        if any(not isinstance(run, dict) or not _positive_int(run.get("run_number")) for run in runs):
            raise PassFatal("history-runs")
        if len({run["run_number"] for run in runs}) != len(runs):
            raise PassFatal("history-duplicate")
        runs = sorted(runs, key=lambda run: run["run_number"], reverse=True)
        if anchor is None:
            if not any(_source_metadata(run, current, current_record, cutoff)
                       and run["head_sha"] != current_record["head_sha"] for run in runs):
                return done("history-exhausted")
            git.deepen(current_record["merge_sha"])
            anchor = current_anchor()
        unresolved = set(units)
        reach = None
        inspected = 0
        for run in runs:
            if not unresolved or inspected == 4:
                break
            if not _same_pr_metadata(run, current, current_record, cutoff):
                continue
            try:
                eligible = (_source_metadata(run, current, current_record, cutoff)
                            and run["head_sha"] != current_record["head_sha"]
                            and git.ancestor(run["head_sha"], current_record["head_sha"]))
                if eligible:
                    git.protected_agree(current_record["base_sha"], run["head_sha"], anchor)
                rows, failures = _job_rows(lookup, actions, run, cutoff, names, templates)
                for unit in unresolved & failures:
                    result[unit] = {"reason": "newer-failure", "run_id": run["id"]}
                unresolved.difference_update(failures)
                if not eligible or not unresolved:
                    continue
                inspected += 1
                plan_row = rows.get(job_title("plan", jobs))
                if _row_outcome(plan_row, cutoff) != "success":
                    raise PassError("plan-not-successful")
                log = lookup.get(f"{actions}/jobs/{plan_row['id']}/logs", LOG_LIMIT)
                source = parse_pass_record(log)
                if source["pr_number"] != current_record["pr_number"]:
                    continue
                if not _source_record_matches(source, current_record, run):
                    raise PassError("record-scope")
                old_tree = git.source_tree(source, current_record["base_sha"], anchor)
                changes = git.changed(old_tree, current_record["tree_sha"])
                if any(status == "D" and path.startswith("bench/") and path.count("/") == 1
                       and path[6:] not in bench for status, path in changes):
                    raise PassError("deleted-bench-reach")
                if reach is None and any(path.startswith("bench/") for _, path in changes):
                    reach = Reach(jobs, bench)
                reached = remembered_reach(jobs, bench, [path for _, path in changes], reach)
                for unit in sorted(unresolved.copy()):
                    job = unit.split("[", 1)[0]
                    if job in reached or not _compatible_config(unit, jobs, current_record, source):
                        continue
                    displays = expected[unit]
                    outcomes = [_row_outcome(rows.get(display), cutoff) for display in displays]
                    if all(outcome == "success" for outcome in outcomes):
                        evidence_rows = [rows[display] for display in sorted(displays)]
                        result[unit] = {
                            "run_id": run["id"], "attempt": 1, "head_sha": source["head_sha"],
                            "merge_sha": source["merge_sha"], "tree_sha": source["tree_sha"],
                            "base_sha": source["base_sha"], "jobs": [
                                {"id": row["id"], "name": row["name"],
                                 "steps": [{"name": step.get("name"), "status": step.get("status"),
                                            "conclusion": step.get("conclusion")} for step in row["steps"]
                                           if isinstance(step, dict)]} for row in evidence_rows],
                        }
                        unresolved.remove(unit)
                    elif "unknown" in outcomes:
                        result[unit] = {"reason": "unknown-outcome"}
                        unresolved.remove(unit)
            except PassFatal:
                raise
            except PassError as error:
                for unit in unresolved:
                    result[unit] = {"reason": str(error)}
                return done(str(error))
        return done("settled" if not unresolved else "candidate-limit" if inspected == 4 else "history-exhausted")
    except PassFatal as error:
        return done(str(error), True)
    except Exception as error:
        return done(str(error) or "invalid-input", True)


ELF_STEP = "Preserve the AArch64 ELF image and provenance"
SHARD_OUTPUTS = {
    "selfhost": "selfhost_shards",
    "selfhost-darwin": "selfhost_darwin_shards",
    "selfhost-windows": "selfhost_windows_shards",
}


def _elf_deal_inputs(git, tree):
    """The dealer's files and the regular gate names in a tested tree."""
    raw = git.run("ls-tree", "-r", "-z", "--full-tree", tree, "--", "bench").stdout
    fixed, members = {}, set()
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        try:
            metadata, path = entry.split(b"\t", 1)
            mode, kind, sha = metadata.split(b" ")
            name = path.decode("utf-8", "strict")
        except (ValueError, UnicodeDecodeError) as error:
            raise PassError("elf-tree-entry") from error
        if name in ("bench/selfhost_gates.sh", "bench/selfhost_gates.weights", "bench/selfhost_gates.memory"):
            if kind != b"blob" or mode not in (b"100644", b"100755"):
                raise PassError("elf-dealer-file")
            fixed[name] = (mode, sha)
        if re.fullmatch(r"bench/(?:selfhost|native)_.*_exercise\.sh", name):
            if kind != b"blob" or mode not in (b"100644", b"100755"):
                raise PassError("elf-gate-kind")
            members.add(name)
    if len(fixed) != 3:
        raise PassError("elf-dealer-file")
    return fixed, members


def elf_owner(evidence, current_tree, directory=ROOT, deadline=None):
    """Use an admitted successful Linux step only when its deal is unchanged."""
    if not _sha(current_tree):
        return None
    try:
        candidates = []
        for unit, source in evidence.items():
            match = re.fullmatch(r"selfhost\[([1-9])/9\]", unit)
            if match and any(step.get("name") == ELF_STEP and step.get("status") == "completed"
                             and step.get("conclusion") == "success"
                             for row in source["jobs"] for step in row["steps"]):
                candidates.append((int(match.group(1)), source["tree_sha"]))
        if not candidates:
            return None
        git = PassGit(directory, deadline if deadline is not None else time.monotonic() + 4)
        current = _elf_deal_inputs(git, current_tree)
        trees, owners = {}, set()
        for owner, tree in candidates:
            if not _sha(tree):
                return None
            if tree not in trees:
                trees[tree] = _elf_deal_inputs(git, tree)
            if trees[tree] != current:
                return None
            owners.add(owner)
        return next(iter(owners)) if len(owners) == 1 else None
    except (PassError, KeyError, TypeError, ValueError):
        return None


def compose_passes(baseline, jobs, lookup, mode, current_tree=None, directory=ROOT, deadline=None):
    """Make the fresh units and verdict, closing fresh jobs over real needs."""
    baseline = set(baseline)
    units = proof_units(baseline)
    if mode not in ("on", "shadow") or set(lookup["units"]) != units:
        raise PassError("composition-input")
    evidence = {unit: row for unit, row in lookup["units"].items() if "reason" not in row}
    owner = elf_owner(evidence, current_tree, directory, deadline) if "selfhost-linux-arm64" in baseline else None
    fresh = units - evidence.keys()
    reasons = {unit: row["reason"] if "reason" in row else "candidate"
               for unit, row in lookup["units"].items()}
    while True:
        running_jobs = {unit.split("[", 1)[0] for unit in fresh}
        needed = {}
        for consumer in sorted(running_jobs):
            for producer in jobs[consumer]["needs"]:
                if producer in NOT_PLANNED:
                    continue
                if producer not in baseline:
                    raise PassError("producer-outside-baseline")
                if consumer == "selfhost-linux-arm64" and producer == "selfhost":
                    required = ({f"selfhost[{owner}/9]"} if owner is not None
                                else proof_units({"selfhost"}))
                else:
                    required = proof_units({producer})
                for unit in required - fresh:
                    needed.setdefault(unit, f"required-by:{consumer}")
        if not needed:
            break
        fresh.update(needed)
        reasons.update(needed)
    carried_units = units - fresh

    def credit(unit):
        row = evidence[unit]
        return {"unit": unit, "run_id": row["run_id"], "attempt": row["attempt"],
                "head_sha": row["head_sha"], "merge_sha": row["merge_sha"]}

    proposed = [credit(unit) for unit in sorted(carried_units)]
    actual_fresh = fresh if mode == "on" else units
    actual_jobs = {unit.split("[", 1)[0] for unit in actual_fresh}
    arrays = {output: [shard for shard in range(1, 10) if f"{job}[{shard}/9]" in actual_fresh]
              for job, output in SHARD_OUTPUTS.items()}
    verdict = {"version": 1, "mode": mode, "carried": proposed if mode == "on" else [],
               "would_carry": proposed if mode == "shadow" else [], "reasons": reasons,
               "requests": lookup["requests"], "stop_reason": lookup["stop_reason"],
               "elf_owner": owner}
    return {"baseline_jobs": sorted(baseline), "jobs": sorted(actual_jobs), **arrays, "verdict": verdict}


def action_context(event, environment):
    """The run and effective job inputs, or no context when not in Actions."""
    try:
        repository = environment["GITHUB_REPOSITORY"]
        workflow = environment["GITHUB_WORKFLOW_REF"].split("@", 1)[0]
        if workflow != f"{repository}/{PASS_PATH}":
            raise PassError("workflow-ref")
        context = {"repository": repository, "repository_id": int(environment["GITHUB_REPOSITORY_ID"]),
                   "workflow_path": PASS_PATH, "event_name": environment["GITHUB_EVENT_NAME"],
                   "ref": environment["GITHUB_REF"], "sha": environment["GITHUB_SHA"],
                   "run_id": int(environment["GITHUB_RUN_ID"]), "run_number": int(environment["GITHUB_RUN_NUMBER"]),
                   "run_attempt": int(environment["GITHUB_RUN_ATTEMPT"])}
        config = {"darwin_runner": environment["CI_DARWIN_RUNNER"],
                  "darwin_debug_runner": environment["CI_DARWIN_DEBUG_RUNNER"],
                  "selfhost_lanes": environment["CI_SELFHOST_LANES"],
                  "selfhost_lanes_darwin": environment["CI_SELFHOST_LANES_DARWIN"]}
        return context, config, pass_record(event, context, config)
    except (KeyError, TypeError, ValueError, PassError) as error:
        raise PassError("actions-context") from error


def carry_line(credit, shadow=False):
    prefix = "would carry over" if shadow else "carried over"
    return (f"{prefix}: {credit['unit']} from run {credit['run_id']} attempt {credit['attempt']}, "
            f"head {credit['head_sha']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME"))
    parser.add_argument("--ref", default=os.environ.get("GITHUB_REF", ""))
    parser.add_argument("--files", nargs="*", help="the changed files, instead of asking the API")
    parser.add_argument("--sha", default=os.environ.get("GITHUB_SHA", ""), help="the commit a scheduled run tests")
    parser.add_argument("--base-workflow", help="the base branch's workflow file, instead of asking the API")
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

    event, context, config, record = None, None, None, None
    if args.event == "pull_request" and os.environ.get("GITHUB_EVENT_NAME") == args.event:
        try:
            with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as event_file:
                event = json.load(event_file)
            context, config, record = action_context(event, os.environ)
            print(encode_pass_record(record))
        except (KeyError, OSError, TypeError, ValueError, PassError):
            print("ci_plan: checkout could not be recorded; remembered passes are disabled", file=sys.stderr)

    quota = {}
    files = args.files
    if files is None and args.event == "pull_request":
        try:
            files = pull_request_files(os.environ["GITHUB_EVENT_PATH"], os.environ["GITHUB_TOKEN"],
                                       os.environ["GITHUB_REPOSITORY"], quota)
        except (http.client.HTTPException, KeyError, OSError, TypeError, ValueError):
            files = None
            print("ci_plan: could not read pull request files, so every job runs", file=sys.stderr)

    ci_jobs = None
    if args.event == "pull_request" and files is not None and touches_ci(files):
        if args.base_workflow:
            base_text = Path(args.base_workflow).read_text(encoding="utf-8")
        else:
            base_text = base_workflow(os.environ.get("GITHUB_EVENT_PATH"), os.environ.get("GITHUB_TOKEN"),
                                      os.environ.get("GITHUB_REPOSITORY"), quota)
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
    baseline = set(selected)
    mode = ("on" if os.environ.get("CI_REMEMBERED_PASSES") == "on"
            and isinstance(event, dict) and event.get("action") == "synchronize" else "shadow")
    lookup = {"units": {unit: {"reason": "history-unavailable"} for unit in proof_units(baseline)},
              "requests": 0, "stop_reason": "history-unavailable"}
    lookup_deadline = time.monotonic() + 20
    if record is not None and os.environ.get("GITHUB_TOKEN"):
        lookup = remembered_passes(baseline, jobs, bench, event, context, config,
                                   PassTransport(os.environ["GITHUB_TOKEN"]), quota.get("remaining"))
    try:
        composed = compose_passes(baseline, jobs, lookup, mode, record["tree_sha"] if record else None,
                                  deadline=lookup_deadline)
    except Exception:
        lookup = {"units": {unit: {"reason": "composition-error"} for unit in proof_units(baseline)},
                  "requests": lookup.get("requests", 0), "stop_reason": "composition-error"}
        composed = compose_passes(baseline, jobs, lookup, "shadow")
    ordered = composed["jobs"]
    verdict = composed["verdict"]
    print(f"{reason}: {len(ordered)} of {len(jobs) - len(NOT_PLANNED)} jobs")
    for name in ordered:
        print(f"  {name}")
    skipped = sorted(set(jobs) - baseline - NOT_PLANNED)
    if skipped:
        print(f"skipped: {', '.join(skipped)}")
    print(f"remembered passes: {verdict['requests']} requests, {verdict['stop_reason']}")
    for unit, why in sorted(verdict["reasons"].items()):
        if why.startswith("required-by:"):
            print(f"required: {unit} ({why})")
    lines = ([carry_line(item) for item in verdict["carried"]]
             + [carry_line(item, True) for item in verdict["would_carry"]])
    for line in lines:
        print(line)

    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as f:
            for key in ("baseline_jobs", "jobs", *SHARD_OUTPUTS.values(), "verdict"):
                f.write(f"{key}={json.dumps(composed[key], separators=(',', ':'))}\n")
            for key, environment in (("darwin_runner", "CI_DARWIN_RUNNER"),
                                     ("darwin_debug_runner", "CI_DARWIN_DEBUG_RUNNER")):
                if environment in os.environ:
                    f.write(f"{key}={os.environ[environment]}\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(f"**{reason}**: {len(ordered)} jobs\n\n")
            f.write("".join(f"- `{name}`\n" for name in ordered))
            if skipped:
                f.write(f"\nSkipped: {', '.join(f'`{n}`' for n in skipped)}\n")
            if lines:
                f.write("\n" + "\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
