# Compile with --overflowChecks:on --boundChecks:on; unsigned arithmetic wraps.
let n = 10
var perm = newSeq[int](n)
var perm1 = newSeq[int](n)
var count = newSeq[int](n)
for i in 0..<n: perm1[i]=i
var maxFlips=0
var pc=0
var checksum=0
var r=n
while true:
  while r != 1:
    count[r-1]=r
    dec r
  for i in 0..<n: perm[i]=perm1[i]
  var flips=0
  var k=perm[0]
  while k != 0:
    for i in 0..<(k+1) div 2: swap(perm[i],perm[k-i])
    inc flips
    k=perm[0]
  maxFlips=max(maxFlips,flips)
  if pc mod 2 == 0: checksum += flips
  else: checksum -= flips
  var finished = false
  while true:
    if r == n:
      finished = true
      break
    let first=perm1[0]
    for i in 0..<r: perm1[i]=perm1[i+1]
    perm1[r]=first
    dec count[r]
    if count[r]>0: break
    inc r
  if finished: break
  inc pc
echo "result=",checksum,":",maxFlips
