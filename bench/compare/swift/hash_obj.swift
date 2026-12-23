// -O and -Onone check overflow and bounds; dictionary keys use object identity.
final class Node { let value:Int32; init(_ v:Int32) { value=v } }
let seed=CommandLine.argc
var keys=[Node](),missing=[Node](),table=[ObjectIdentifier:Int32]()
for i in 0..<200_000 {let n=Node(Int32(i)+seed);keys.append(n);table[ObjectIdentifier(n)]=Int32(i)}
for i in 0..<50_000 {missing.append(Node(Int32(i)+seed))}
var sum:Int64=0
for _ in 0..<240 {for n in keys {sum += Int64(table[ObjectIdentifier(n)]!)};for n in missing {if table[ObjectIdentifier(n)] != nil {sum += 1}}}
print("result=\(sum)")
