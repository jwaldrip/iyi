#!/usr/bin/env bash
# The typed pipeline gate, part 4 of 4: sections 4b to 4f, module dispatch and diamond checks (4f3 and 4f4),
# sections 4l and 4m, the mutation proofs of section 5 and the loop refusals of section 4i-d. From section 2
# it runs the one fixture whose phase a proof in section 5 reads.
# bench/selfhost_pipeline.sh holds the gate and says what each of its four parts runs.
#
#   bash bench/selfhost_pipeline_4_exercise.sh
#
# Exit status 0 when every check and proof of this part holds, 1 otherwise.
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PIPELINE_PART=4
. "$REPO/bench/selfhost_pipeline.sh"
