# Compile with --overflowChecks:on --boundChecks:on; unsigned arithmetic wraps.
import std/tables
var counts = initTable[int32,int32]()
for i in 0..<3_000_000: counts[int32(i)] = int32(i)
var sum: int64 = 0
for i in 0..<3_000_000: sum += int64(counts[int32(i)])
echo "result=", sum
