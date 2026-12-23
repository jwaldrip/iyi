// -O and -Onone check overflow and bounds; explicit wrapping is intentional.
final class Point {let x:UInt64,y:UInt64;init(_ x:UInt64,_ y:UInt64){self.x=x;self.y=y};func sum()->UInt64{return x &+ y}}
var total:UInt64=0
for i:UInt64 in 0..<40_000_000 {let point=Point(i,i &+ 1);total ^= point.sum() &* 0x9E3779B97F4A7C15}
print("result=\(total)")
