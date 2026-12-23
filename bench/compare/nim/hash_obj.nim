# Compile with --overflowChecks:on --boundChecks:on; keys use object identity.
import std/[os,tables]
type Node = ref object
  value:int32
let seed=int32(paramCount()+1)
var keys:seq[Node] = @[]
var missing:seq[Node] = @[]
var table=initTable[pointer,int32]()
for i in 0..<200_000:
  let node=Node(value:int32(i)+seed)
  keys.add node
  table[cast[pointer](node)] = int32(i)
for i in 0..<50_000: missing.add Node(value:int32(i)+seed)
var sum:int64=0
for pass in 0..<240:
  for node in keys: sum += int64(table[cast[pointer](node)])
  for node in missing:
    if table.hasKey(cast[pointer](node)): inc sum
echo "result=",sum
