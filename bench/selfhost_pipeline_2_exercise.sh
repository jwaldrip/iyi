#!/usr/bin/env bash
# The typed pipeline gate, part 2 of 4: blocks and captured variables (sections 4i-c and 4i-d), unsafe code (4j) and
# the two link sections 4k.
# bench/selfhost_pipeline.sh holds the gate and says what each of its four parts runs.
#
#   bash bench/selfhost_pipeline_2_exercise.sh
#
# Exit status 0 when every check and proof of this part holds, 1 otherwise.
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PIPELINE_PART=2
. "$REPO/bench/selfhost_pipeline.sh"
