// -O and -Onone check overflow and bounds; explicit wrapping is intentional.
let seed = CommandLine.argc
var source = (0..<256).map { UInt8($0) }
var target = [UInt8](repeating: 0, count: 256)
var sum: Int64 = 0
for i in 0..<6_000_000 { let index = (i + Int(seed)) & 255; source[index] = UInt8(i & 255); target.replaceSubrange(0..<256, with: source); sum += Int64(target[index]) }
print("result=\(sum)")
