// -O and -Onone check overflow and bounds; explicit wrapping is intentional.
let n = 10
var perm = [Int](repeating: 0, count: n), perm1 = Array(0..<n), count = [Int](repeating: 0, count: n)
var maxFlips = 0, pc = 0, checksum = 0, r = n
outer: while true {
  while r != 1 { count[r-1] = r; r -= 1 }
  for i in 0..<n { perm[i] = perm1[i] }
  var flips = 0, k = perm[0]
  while k != 0 { for i in 0..<((k+1)/2) { perm.swapAt(i,k-i) }; flips += 1; k = perm[0] }
  maxFlips = max(maxFlips,flips); checksum += pc % 2 == 0 ? flips : -flips
  while true {
    if r == n { break outer }
    let first = perm1[0]
    for i in 0..<r { perm1[i] = perm1[i+1] }
    perm1[r] = first; count[r] -= 1
    if count[r] > 0 { break }; r += 1
  }
  pc += 1
}
print("result=\(checksum):\(maxFlips)")
