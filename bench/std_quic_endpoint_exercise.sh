#!/usr/bin/env bash
set -eu
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
bash "$REPO/bench/fetch_helper/certs.sh" "$WORK" >/dev/null 2>&1
"${IYI:-$REPO/bin/iyi}" run "$REPO/bench/std_quic_endpoint_exercise.iyi" "$WORK"
