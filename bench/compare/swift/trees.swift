// -O and -Onone check overflow and bounds; explicit wrapping is intentional.
final class Node {
  let left: Node?, right: Node?
  init(_ left: Node?, _ right: Node?) {
    self.left = left
    self.right = right
  }
  func check() -> Int {
    guard let l = left, let r = right else { return 1 }
    return 1 + l.check() + r.check()
  }
}
func make(_ depth: Int) -> Node {
  if depth == 0 { return Node(nil, nil) }
  return Node(make(depth - 1), make(depth - 1))
}
var total = Int64(make(17).check())
let long = make(16)
for depth in stride(from: 4, through: 16, by: 2) {
  for _ in 0..<(1 << (16 - depth + 4)) { total += Int64(make(depth).check()) }
}
total += Int64(long.check())
print("result=\(total)")
