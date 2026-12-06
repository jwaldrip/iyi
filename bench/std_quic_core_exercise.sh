#!/usr/bin/env bash
set -eu

REPO="$(cd "$(dirname "$0")/.." && pwd)"
IYI="${IYI:-$REPO/bin/iyi}"
OPENSSL="${OPENSSL:-openssl}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN* | Windows_NT)
    REPO="$(cygpath -m "$REPO")"
    WORK="$(cygpath -m "$WORK")"
    PSEP=';'
    ;;
  *) PSEP=':' ;;
esac
export IYI_PATH="$REPO/src${PSEP}$REPO/samples/iyi"

python3 - "$REPO/bench/fixtures/quic_tls_interop.py" "$WORK" "$OPENSSL" <<'PY'
import importlib.util
import pathlib
import sys
spec = importlib.util.spec_from_file_location("quic_tls_interop", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.make_certificates(pathlib.Path(sys.argv[2]), sys.argv[3])
PY

args=("$WORK/leaf.pem" "$WORK/leaf.key" "$WORK/ca.pem" "$WORK/wrong.pem")
"$IYI" build -o "$WORK/core" "$REPO/bench/std_quic_core_exercise.iyi"
"$WORK/core" "${args[@]}"

for mutation in padding held; do
  mkdir -p "$WORK/$mutation/std"
  python3 - "$REPO/src/std/quic_core.iyi" "$WORK/$mutation/std/quic_core.iyi" "$mutation" <<'PY'
import pathlib
import sys
source = pathlib.Path(sys.argv[1]).read_text()
if sys.argv[3] == "padding":
    old = "while payload.size < capacity"
    new = "while false"
else:
    old = "if buffer && buffer.read_keys && !buffer.discarded"
    new = "if buffer && buffer.read_keys && !buffer.discarded && false"
if source.count(old) != 1:
    raise SystemExit("mutation site missing or ambiguous: " + sys.argv[3])
pathlib.Path(sys.argv[2]).write_text(source.replace(old, new))
PY
  IYI_PATH="$WORK/$mutation${PSEP}$IYI_PATH" "$IYI" build -o "$WORK/core-$mutation" "$REPO/bench/std_quic_core_exercise.iyi"
  if "$WORK/core-$mutation" "${args[@]}" >"$WORK/$mutation.log" 2>&1; then
    echo "$mutation mutation was accepted"
    exit 1
  fi
  if [ "$mutation" = padding ]; then
    expected='client Initial below 1200'
  else
    expected='handshake needed a PTO without loss'
  fi
  if ! grep -qF "$expected" "$WORK/$mutation.log"; then
    echo "$mutation mutation failed at the wrong assertion"
    cat "$WORK/$mutation.log"
    exit 1
  fi
  echo "$mutation mutation rejected: $expected"
done
