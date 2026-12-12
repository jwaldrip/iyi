#!/usr/bin/env bash
# The typed pipeline gate, part 1 of 4: every fixture against the hosted executable, the prelude programs and the
# compiler's own tools, the floor and the refusal table (sections 2 to 6), and sections 4f2 to 4i-b2. Only this part
# writes bench/selfhost_pipeline.floor and bench/selfhost_pipeline_table.floor (SELFHOST_PIPELINE_RAISE=1).
# bench/selfhost_pipeline.sh holds the gate and says what each of its four parts runs.
#
#   bash bench/selfhost_pipeline_1_exercise.sh
#
# Exit status 0 when every check and proof of this part holds, 1 otherwise.
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PIPELINE_PART=1
. "$REPO/bench/selfhost_pipeline.sh"
