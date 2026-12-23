// -O and -Onone check overflow and bounds; explicit wrapping is intentional.
let seed=Int(CommandLine.argc)
var strings=[String]()
for i in 0..<4096 { let group=i/4, variant=i%4; let len=group%48+1, changed=(group+seed)%(group%48+1); var bytes=[UInt8](); for j in 0..<len { var byte=UInt8((group+j+seed)%26+65); if variant>=2 && j==changed { byte=90 }; bytes.append(byte) }; strings.append(String(decoding:bytes,as:UTF8.self)) }
var sum:Int64=0
for _ in 0..<10_000 { for i in 0..<strings.count { for offset in 1...8 { if strings[i] == strings[(i+offset)&4095] { sum += 1 } } } }
print("result=\(sum)")
