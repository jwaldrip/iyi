# Compile with --overflowChecks:on --boundChecks:on; unsigned arithmetic wraps.
var sum: int64 = 0
for i in 0..<300_000_000: sum += int64(i mod 7)
echo "result=", sum
