// -O and -Onone check overflow and bounds; explicit wrapping is intentional.
var counts = [Int32:Int32]()
for i in 0..<3_000_000 { counts[Int32(i)] = Int32(i) }
var sum: Int64 = 0
for i in 0..<3_000_000 { sum += Int64(counts[Int32(i)]!) }
print("result=\(sum)")
