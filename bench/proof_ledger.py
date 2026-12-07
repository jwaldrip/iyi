#!/usr/bin/env python3
"""Check that every mutation proof a host left to another host was proven there.

    python3 bench/proof_ledger.py --require path/to/downloaded/logs
    python3 bench/proof_ledger.py --self-test

On a deferring run (bench/lib/mutation.sh, MUTATION_DEFER_TO) a host runs the
proofs bench/selfhost_gates.hostproofs lists for it and leaves the rest to the
proving host. bench/selfhost_gates.sh writes one ledger per gate,
<gate>.proofs.tsv, five tab-separated columns: host, gate, verdict, label,
target.

    caught     the mutation was applied here and the gate's check failed
    deferred   the proof was left to the host in the target column
    ended      the gate ended; the label column holds its exit status

A deferred proof is proven when one run of the same gate on the target host
caught the same label at least as often as it was deferred. For one that was
not, the check exits 1 and says which of three things happened:

  - the target's gate passed without the proof: it is the deferring host's
    own, and the row to add to bench/selfhost_gates.hostproofs is printed;
  - the target's gate failed or did not finish: nothing to add, the target's
    own job has to pass first;
  - the target left no ledger for the gate: its job did not reach the gate,
    was cancelled, or its logs are missing.

A listed proof the target host caught as well is reported without failing,
so its row can be removed.
"""

import argparse
from collections import Counter
from pathlib import Path
import subprocess
import sys
import tempfile

HOST_PROOFS = Path(__file__).resolve().with_name("selfhost_gates.hostproofs")
DEFAULT_TARGET = "linux-x86_64"


class GateRun:
    """One ledger file: one gate, run once on one host."""

    def __init__(self, path):
        self.path = path
        self.host = None
        self.gate = None
        self.caught = Counter()    # label -> times
        self.deferred = Counter()  # (label, target) -> times
        self.exit = None           # the gate's exit status; None when it never ended


def host_proofs(path):
    rows = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 3 or not all(fields):
            raise ValueError(f"{path}:{number}: expected host, gate and label separated by tabs")
        rows.append(tuple(fields))
    return rows


def read_ledgers(directories):
    files = sorted({path.resolve() for directory in directories
                    for path in Path(directory).rglob("*.proofs.tsv") if path.is_file()})
    runs = []
    for path in files:
        run = GateRun(path)
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            fields = line.split("\t")
            where = f"{path}:{number}"
            if len(fields) != 5 or not all(fields):
                raise ValueError(f"{where}: a ledger row has five tab-separated columns")
            host, gate, verdict, label, target = fields
            if run.host is None:
                run.host, run.gate = host, gate
            elif (host, gate) != (run.host, run.gate):
                raise ValueError(f"{where}: a ledger holds one gate on one host, and this row is {host} {gate}")
            if verdict == "caught" and target == "-":
                run.caught[label] += 1
            elif verdict == "deferred" and target not in ("-", host):
                run.deferred[label, target] += 1
            elif verdict == "ended" and target == "-" and label.isdigit():
                run.exit = int(label)
            else:
                raise ValueError(f"{where}: invalid proof ledger row")
        if run.host is not None:
            runs.append(run)
    return files, runs


def ended(provers):
    states = sorted({"did not finish" if run.exit is None else f"exit {run.exit}" for run in provers})
    return ", ".join(states)


def check(directories, require):
    files, runs = read_ledgers(directories)
    if not files:
        print("No proof ledger files found.")
        return 2 if require else 0

    listed_rows = host_proofs(HOST_PROOFS)
    listed = set(listed_rows)
    by_host_gate = {}
    for run in runs:
        by_host_gate.setdefault((run.host, run.gate), []).append(run)

    for host in sorted({run.host for run in runs}):
        mine = [run for run in runs if run.host == host]
        caught = sum(sum(run.caught.values()) for run in mine)
        left = sum(sum(run.deferred.values()) for run in mine)
        from_list = sum(times for run in mine for label, times in run.caught.items()
                        if (host, run.gate, label) in listed or (host, run.gate, "*") in listed)
        print(f"{host}: {len(mine)} gate runs, {caught} caught, {left} left to another host, "
              f"{from_list} ran from the list")

    unproven = 0
    for run in sorted(runs, key=lambda item: (item.host, item.gate, str(item.path))):
        by_target = {}
        for (label, target), times in sorted(run.deferred.items()):
            provers = by_host_gate.get((target, run.gate), [])
            if not any(prover.caught[label] >= times for prover in provers):
                by_target.setdefault(target, []).append(label)
        for target, labels in sorted(by_target.items()):
            provers = by_host_gate.get((target, run.gate), [])
            unproven += len(labels)
            lead = f"NOT PROVEN: {run.host} left {len(labels)} of {run.gate}'s proofs to {target}, and"
            if not provers:
                print(f"{lead} {target} has no ledger for that gate in this run: its job did not reach "
                      f"the gate, was cancelled, or its logs are missing.")
                print("Nothing to add to bench/selfhost_gates.hostproofs. The proofs:")
                for label in labels:
                    print(f"  {label}")
            elif any(prover.exit == 0 for prover in provers):
                print(f"{lead} {target}'s gate passed without them. They are {run.host}'s own.")
                print("Add to bench/selfhost_gates.hostproofs:")
                for label in labels:
                    print(f"{run.host}\t{run.gate}\t{label}")
            else:
                print(f"{lead} {target}'s gate did not pass ({ended(provers)}), so this run did not prove them.")
                print(f"Nothing to add to bench/selfhost_gates.hostproofs: {target}'s gate has to pass first. "
                      f"The proofs:")
                for label in labels:
                    print(f"  {label}")

    targets = {target for run in runs for _, target in run.deferred}
    if not targets and any(run.host == DEFAULT_TARGET for run in runs):
        targets.add(DEFAULT_TARGET)
    for host, gate, label in listed_rows:
        mine = [name for run in by_host_gate.get((host, gate), []) for name in run.caught]
        wanted = set(mine) if label == "*" else {label}
        if not wanted:
            continue
        also = sorted(target for target in targets if target != host and all(
            any(prover.caught[name] for prover in by_host_gate.get((target, gate), [])) for name in wanted))
        if also:
            print(f"this row can go: {host}\t{gate}\t{label} (also caught by {', '.join(also)})")

    if unproven:
        print(f"{unproven} deferred proofs were not proven in this run.")
    return 1 if unproven else 0


def self_test():
    listed = host_proofs(HOST_PROOFS)
    if not listed:
        print("proof ledger self-test: the host-proof list is empty", file=sys.stderr)
        return 1
    host, gate, own_label = listed[0]
    target = DEFAULT_TARGET if host != DEFAULT_TARGET else "darwin-arm64"
    shared = "self-test shared proof"
    deferring = (f"{host}\t{gate}\tcaught\t{own_label}\t-\n"
                 f"{host}\t{gate}\tdeferred\t{shared}\t{target}\n"
                 f"{host}\t{gate}\tdeferred\t{shared}\t{target}\n"
                 f"{host}\t{gate}\tended\t0\t-\n")
    both = f"{target}\t{gate}\tcaught\t{shared}\t-\n" * 2
    # Each case: the proving host's ledger, the exit status wanted, text wanted, text refused.
    cases = {
        "complete": (both + f"{target}\t{gate}\tcaught\t{own_label}\t-\n{target}\t{gate}\tended\t0\t-\n", 0,
                     [f"this row can go: {host}\t{gate}\t{own_label}",
                      f"{host}: 1 gate runs, 1 caught, 2 left to another host, 1 ran from the list"],
                     ["NOT PROVEN"]),
        "caught once of twice": (f"{target}\t{gate}\tcaught\t{shared}\t-\n{target}\t{gate}\tended\t0\t-\n", 1,
                                 [f"{target}'s gate passed without them", f"{host}\t{gate}\t{shared}"], []),
        "the proving gate failed": (f"{target}\t{gate}\tended\t1\t-\n", 1,
                                    [f"{target}'s gate did not pass (exit 1)", f"  {shared}"],
                                    ["Add to bench/selfhost_gates.hostproofs"]),
        "the proving gate did not finish": (f"{target}\t{gate}\tcaught\t{shared}\t-\n", 1,
                                            ["did not finish"], ["Add to bench/selfhost_gates.hostproofs"]),
        "no proving ledger": ("", 1, [f"{target} has no ledger for that gate"],
                              ["Add to bench/selfhost_gates.hostproofs"]),
    }
    command = [sys.executable, str(Path(__file__).resolve()), "--require"]
    with tempfile.TemporaryDirectory() as scratch:
        for number, (name, (proving, status, wanted, refused)) in enumerate(cases.items()):
            directory = Path(scratch) / str(number)
            (directory / "deferring").mkdir(parents=True)
            (directory / "proving").mkdir()
            (directory / "deferring" / f"{gate}.proofs.tsv").write_text(deferring, encoding="utf-8")
            if proving:
                (directory / "proving" / f"{gate}.proofs.tsv").write_text(proving, encoding="utf-8")
            ran = subprocess.run(command + [str(directory)], capture_output=True, text=True)
            if (ran.returncode != status or not all(text in ran.stdout for text in wanted)
                    or any(text in ran.stdout for text in refused)):
                print(f"proof ledger self-test failed: {name}: exit {ran.returncode}, wanted {status}\n"
                      f"{ran.stdout}{ran.stderr}", file=sys.stderr)
                return 1
            print(f"proof ledger self-test: {name}: exit {ran.returncode}, as it must")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--require", action="store_true", help="fail when no ledger file exists")
    parser.add_argument("--self-test", action="store_true", help="check complete and incomplete runs")
    parser.add_argument("directories", nargs="*", help="directories holding gate log artifacts")
    args = parser.parse_args()
    if args.self_test:
        if args.directories or args.require:
            parser.error("--self-test takes no directories or --require")
        return self_test()
    if not args.directories:
        parser.error("give at least one ledger directory")
    return check(args.directories, args.require)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, UnicodeError, ValueError) as error:
        print(f"proof ledger: {error}", file=sys.stderr)
        sys.exit(1)
