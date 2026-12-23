// -O and -Onone check overflow and bounds; the generator explicitly wraps.
protocol Value { func value()->Int32 }
final class D0: Value { func value()->Int32 { 0 } }
final class D1: Value { func value()->Int32 { 1 } }
final class D2: Value { func value()->Int32 { 2 } }
final class D3: Value { func value()->Int32 { 3 } }
final class D4: Value { func value()->Int32 { 4 } }
final class D5: Value { func value()->Int32 { 5 } }
final class D6: Value { func value()->Int32 { 6 } }
final class D7: Value { func value()->Int32 { 7 } }
final class D8: Value { func value()->Int32 { 8 } }
final class D9: Value { func value()->Int32 { 9 } }
final class D10: Value { func value()->Int32 { 10 } }
final class D11: Value { func value()->Int32 { 11 } }
final class D12: Value { func value()->Int32 { 12 } }
final class D13: Value { func value()->Int32 { 13 } }
final class D14: Value { func value()->Int32 { 14 } }
final class D15: Value { func value()->Int32 { 15 } }
final class D16: Value { func value()->Int32 { 16 } }
final class D17: Value { func value()->Int32 { 17 } }
final class D18: Value { func value()->Int32 { 18 } }
final class D19: Value { func value()->Int32 { 19 } }
final class D20: Value { func value()->Int32 { 20 } }
final class D21: Value { func value()->Int32 { 21 } }
final class D22: Value { func value()->Int32 { 22 } }
final class D23: Value { func value()->Int32 { 23 } }
func make(_ k:UInt64)->any Value { switch k {case 0: return D0(); case 1: return D1(); case 2: return D2(); case 3: return D3(); case 4: return D4(); case 5: return D5(); case 6: return D6(); case 7: return D7(); case 8: return D8(); case 9: return D9(); case 10: return D10(); case 11: return D11(); case 12: return D12(); case 13: return D13(); case 14: return D14(); case 15: return D15(); case 16: return D16(); case 17: return D17(); case 18: return D18(); case 19: return D19(); case 20: return D20(); case 21: return D21(); case 22: return D22(); default: return D23() } }
var state=UInt64(CommandLine.argc);var entries=[any Value]()
for _ in 0..<4096 {state=(state &* 1664525 &+ 1013904223) & 0xFFFFFFFF;entries.append(make((state >> 16)%24))}
var sum:Int64=0
for _ in 0..<90_000 {for entry in entries {sum += Int64(entry.value())}}
print("result=\(sum)")
