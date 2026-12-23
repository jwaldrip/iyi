# Compile with --overflowChecks:on --boundChecks:on; unsigned arithmetic wraps.
var items: seq[int32] = @[]
for i in 0..<64_000_000: items.add int32(i)
var sum: int64 = 0
for v in items: sum += int64(v)
echo "result=", sum
