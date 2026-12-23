# Compile with --overflowChecks:on --boundChecks:on; unsigned arithmetic wraps.
type Node = ref object
  left,right: Node
proc make(depth:int):Node =
  if depth==0: return Node()
  Node(left:make(depth-1),right:make(depth-1))
proc check(node:Node):int =
  if node.left==nil or node.right==nil: return 1
  1+node.left.check()+node.right.check()
var total=int64(make(17).check())
let long=make(16)
for depth in countup(4,16,2):
  for i in 0..<(1 shl (16-depth+4)): total += int64(make(depth).check())
total += int64(long.check())
echo "result=",total
