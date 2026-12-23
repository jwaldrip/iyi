// -O and -Onone check overflow and bounds; explicit wrapping is intentional.
var items = [Int32]()
for i in 0..<64_000_000 { items.append(Int32(i)) }
var sum: Int64 = 0
for item in items { sum += Int64(item) }
print("result=\(sum)")
