#!/usr/bin/env python3
"""Check that each deferred mutation proof was caught by its named host.

    python3 bench/proof_ledger.py --require path/to/downloaded/logs
    python3 bench/proof_ledger.py --self-test

Each gate writes a five-column TSV ledger. The host-only list is a three-column
TSV of proofs a deferring host still runs. A wildcard label keeps the whole
gate on that host. A listed proof also caught by the proving host is reported
without failing the run, so the row can be reviewed and removed.
"""

import argparse
from collections import Counter
from pathlib import Path
import subprocess
import sys
import tempfile

HOST_PROOFS = Path(__file__).resolve().with_name("selfhost_gates.hostproofs")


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
    rows = []
    for path in files:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            fields = line.split("\t")
            if (len(fields) != 5 or not all(fields)
                    or fields[2] not in ("caught", "deferred")
                    or (fields[2] == "caught" and fields[4] != "-")
                    or (fields[2] == "deferred" and (fields[4] == "-" or fields[0] == fields[4]))):
                raise ValueError(f"{path}:{number}: invalid proof ledger row")
            rows.append(tuple(fields))
    return files, rows


def check(directories, require):
    files, rows = read_ledgers(directories)
    if not files:
        print("No proof ledger files found.")
        return 2 if require else 0

    listed_rows = host_proofs(HOST_PROOFS)
    listed = set(listed_rows)
    caught = {(host, gate, label) for host, gate, verdict, label, _ in rows if verdict == "caught"}
    targets = {target for _, _, verdict, _, target in rows if verdict == "deferred"}
    if not targets and any(host == "linux-x86_64" for host, _, _ in caught):
        targets.add("linux-x86_64")

    counts = Counter()
    for host, gate, verdict, label, _ in rows:
        counts[host, verdict] += 1
        if verdict == "caught" and ((host, gate, label) in listed or (host, gate, "*") in listed):
            counts[host, "listed"] += 1
    for host in sorted({row[0] for row in rows}):
        print(f"{host}: {counts[host, 'caught']} caught, {counts[host, 'deferred']} left, "
              f"{counts[host, 'listed']} ran from the list")

    missing = 0
    for host, gate, verdict, label, target in rows:
        if verdict == "deferred" and (target, gate, label) not in caught:
            print(f'NOT PROVEN: {host} left "{label}" of {gate} to {target}, '
                  f'and {target} did not prove it in this run.')
            print("Add to bench/selfhost_gates.hostproofs:")
            print(f"{host}\t{gate}\t{label}")
            missing += 1

    for host, gate, label in listed_rows:
        if label == "*":
            local_labels = {proof for h, g, proof in caught if h == host and g == gate}
            proving_hosts = [target for target in targets if local_labels and
                             all((target, gate, proof) in caught for proof in local_labels)]
        else:
            proving_hosts = [target for target in targets if (target, gate, label) in caught]
        if proving_hosts:
            print(f"this row can go: {host}\t{gate}\t{label} "
                  f"(also caught by {', '.join(sorted(proving_hosts))})")

    return 1 if missing else 0


def self_test():
    listed = host_proofs(HOST_PROOFS)
    if not listed:
        print("proof ledger self-test: the host-proof list is empty", file=sys.stderr)
        return 1
    host, gate, local_label = listed[0]
    target = "linux-x86_64" if host != "linux-x86_64" else "darwin-arm64"
    shared_label = "self-test shared proof"
    local = f"{host}\t{gate}\tcaught\t{local_label}\t-\n"
    deferred = f"{host}\t{gate}\tdeferred\t{shared_label}\t{target}\n"
    caught_local = f"{target}\t{gate}\tcaught\t{local_label}\t-\n"
    caught_shared = f"{target}\t{gate}\tcaught\t{shared_label}\t-\n"
    expected = (f'NOT PROVEN: {host} left "{shared_label}" of {gate} to {target}, '
                f'and {target} did not prove it in this run.')

    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        complete = root / "complete"
        missing = root / "missing"
        complete.mkdir()
        missing.mkdir()
        for directory, proving in ((complete, caught_local + caught_shared), (missing, caught_local)):
            (directory / "host.proofs.tsv").write_text(local + deferred, encoding="utf-8")
            (directory / "target.proofs.tsv").write_text(proving, encoding="utf-8")
        command = [sys.executable, str(Path(__file__).resolve()), "--require"]
        good = subprocess.run(command + [str(complete)], capture_output=True, text=True)
        bad = subprocess.run(command + [str(missing)], capture_output=True, text=True)
        row = f"{host}\t{gate}\t{local_label}"
        missing_row = f"{host}\t{gate}\t{shared_label}"
        good_ok = (good.returncode == 0 and f"this row can go: {row}" in good.stdout
                   and f"{host}: 1 caught, 1 left, 1 ran from the list" in good.stdout)
        bad_ok = bad.returncode == 1 and expected in bad.stdout and missing_row in bad.stdout
        if not good_ok or not bad_ok:
            print(f"proof ledger self-test failed:\ncomplete: exit {good.returncode}\n{good.stdout}{good.stderr}"
                  f"missing: exit {bad.returncode}\n{bad.stdout}{bad.stderr}", file=sys.stderr)
            return 1
    print("proof ledger self-test: complete ledger passed")
    print("proof ledger self-test: missing proof failed and named the row to add")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require", action="store_true", help="fail when no ledger file exists")
    parser.add_argument("--self-test", action="store_true", help="check a complete and an incomplete run")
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
