// -O and -Onone check overflow and bounds; explicit wrapping is intentional.
var sum: Int64 = 0
for i in 0..<300_000_000 { sum += Int64(i % 7) }
print("result=\(sum)")
