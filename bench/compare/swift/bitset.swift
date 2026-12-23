// -O and -Onone check overflow and bounds; explicit wrapping is intentional.
var state = UInt64(CommandLine.argc)
var rows = [[UInt64]]()
for _ in 0..<512 { var row = [UInt64](); for _ in 0..<64 { state = state &* 6364136223846793005 &+ 1442695040888963407; row.append(state) }; rows.append(row) }
var sum: Int64 = 0
for _ in 0..<20 { for row in rows { for v in 0..<4096 { for x in [v, (v+17)&4095, (v+257)&4095] { sum += Int64((row[x/64] >> (x&63)) & 1) } } } }
print("result=\(sum)")
