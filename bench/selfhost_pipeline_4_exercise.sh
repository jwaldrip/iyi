#!/usr/bin/env bash
# The typed pipeline gate, part 4 of 4: sections 4b to 4f, whose checks are the baselines of its proofs, sections 4l
# and 4m, the mutation proofs of section 5 and the loop refusals of section 4i-d. Of section 2 it measures the one
# fixture a proof of section 5 reads the phase of.
# bench/selfhost_pipeline.sh holds the gate and says what each of its four parts runs.
#
#   bash bench/selfhost_pipeline_4_exercise.sh
#
# Exit status 0 when every check and proof of this part holds, 1 otherwise.
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PIPELINE_PART=4
. "$REPO/bench/selfhost_pipeline.sh"
