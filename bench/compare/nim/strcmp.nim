# Compile with --overflowChecks:on --boundChecks:on; unsigned arithmetic wraps.
import std/os
let seed=paramCount()+1
var strings:seq[string] = @[]
for i in 0..<4096:
  let group=i div 4
  let variant=i mod 4
  let size=group mod 48+1
  let changed=(group+seed) mod size
  var s=newString(size)
  for j in 0..<size:
    var b=(group+j+seed) mod 26+65
    if variant>=2 and j==changed: b=90
    s[j]=char(b)
  strings.add s
var sum:int64=0
for pass in 0..<10_000:
  for i in 0..<strings.len:
    for offset in 1..8:
      if strings[i]==strings[(i+offset) and 4095]: inc sum
echo "result=",sum
