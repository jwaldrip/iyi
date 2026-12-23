# Compile with --overflowChecks:on --boundChecks:on; unsigned arithmetic wraps.
import std/os
let seed = paramCount()+1
var source, target: array[256, uint8]
for i in 0..<256: source[i] = uint8(i)
var sum: int64 = 0
for i in 0..<6_000_000:
  let idx = (i+seed) and 255
  source[idx] = uint8(i and 255)
  target = source
  sum += int64(target[idx])
echo "result=", sum
