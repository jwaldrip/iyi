# Compile with --overflowChecks:on --boundChecks:on; unsigned arithmetic wraps.
import std/os
var state = uint64(paramCount()+1)
var rows: seq[seq[uint64]] = @[]
for r in 0..<512:
  var row: seq[uint64] = @[]
  for w in 0..<64:
    state = state * 6364136223846793005'u64 + 1442695040888963407'u64
    row.add state
  rows.add row
var sum: int64 = 0
for pass in 0..<20:
  for row in rows:
    for v in 0..<4096:
      for x in [v, (v+17) and 4095, (v+257) and 4095]:
        sum += int64((row[x div 64] shr (x and 63)) and 1)
echo "result=", sum
