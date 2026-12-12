#!/usr/bin/env bash
# The typed pipeline gate, part 3 of 4: declarations in the order hosted reads the program, and R-3 (section 4k).
# bench/selfhost_pipeline.sh holds the gate and says what each of its four parts runs.
#
#   bash bench/selfhost_pipeline_3_exercise.sh
#
# Exit status 0 when every check and proof of this part holds, 1 otherwise.
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PIPELINE_PART=3
. "$REPO/bench/selfhost_pipeline.sh"
