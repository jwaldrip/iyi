# Compile with --overflowChecks:on --boundChecks:on; unsigned arithmetic wraps.
type Point = ref object
  x,y:uint64
var total:uint64=0
for i in 0'u64..<40_000_000'u64:
  let p=Point(x:i,y:i+1'u64)
  total = total xor ((p.x+p.y)*0x9E3779B97F4A7C15'u64)
echo "result=",total
