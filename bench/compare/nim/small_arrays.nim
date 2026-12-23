# Compile with --overflowChecks:on --boundChecks:on; unsigned arithmetic wraps.
import std/os
let seed = paramCount()+1
var sum: int64 = 0
for i in 0..<10_000_000:
  var items = newSeqOfCap[int32](8)
  for j in 0..<6: items.add int32((i+j+seed) and 255)
  for v in items: sum += int64(v)
echo "result=", sum
