// -O and -Onone check overflow and bounds; explicit wrapping is intentional.
let seed = Int(CommandLine.argc)
var sum: Int64 = 0
for i in 0..<10_000_000 { var items = [Int32](); items.reserveCapacity(8); for j in 0..<6 { items.append(Int32((i+j+seed)&255)) }; for item in items { sum += Int64(item) } }
print("result=\(sum)")
