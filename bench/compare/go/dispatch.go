// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import ("fmt"; "os")
type dispatch interface { value() int }
type d00 struct{}; func(d00)value()int{return 0}
type d01 struct{}; func(d01)value()int{return 1}
type d02 struct{}; func(d02)value()int{return 2}
type d03 struct{}; func(d03)value()int{return 3}
type d04 struct{}; func(d04)value()int{return 4}
type d05 struct{}; func(d05)value()int{return 5}
type d06 struct{}; func(d06)value()int{return 6}
type d07 struct{}; func(d07)value()int{return 7}
type d08 struct{}; func(d08)value()int{return 8}
type d09 struct{}; func(d09)value()int{return 9}
type d10 struct{}; func(d10)value()int{return 10}
type d11 struct{}; func(d11)value()int{return 11}
type d12 struct{}; func(d12)value()int{return 12}
type d13 struct{}; func(d13)value()int{return 13}
type d14 struct{}; func(d14)value()int{return 14}
type d15 struct{}; func(d15)value()int{return 15}
type d16 struct{}; func(d16)value()int{return 16}
type d17 struct{}; func(d17)value()int{return 17}
type d18 struct{}; func(d18)value()int{return 18}
type d19 struct{}; func(d19)value()int{return 19}
type d20 struct{}; func(d20)value()int{return 20}
type d21 struct{}; func(d21)value()int{return 21}
type d22 struct{}; func(d22)value()int{return 22}
type d23 struct{}; func(d23)value()int{return 23}
func makeDispatch(kind int) dispatch {switch kind {case 0:return d00{};case 1:return d01{};case 2:return d02{};case 3:return d03{};case 4:return d04{};case 5:return d05{};case 6:return d06{};case 7:return d07{};case 8:return d08{};case 9:return d09{};case 10:return d10{};case 11:return d11{};case 12:return d12{};case 13:return d13{};case 14:return d14{};case 15:return d15{};case 16:return d16{};case 17:return d17{};case 18:return d18{};case 19:return d19{};case 20:return d20{};case 21:return d21{};case 22:return d22{};default:return d23{}}}
func run(seed uint64) int64 {entries:=[]dispatch{};state:=seed;for index:=0;index<4096;index++ {state=(state*1664525+1013904223)&0xffffffff;entries=append(entries,makeDispatch(int((state>>16)%24)))};var sum int64;for pass:=0;pass<90_000;pass++ {for index:=0;index<len(entries);index++ {sum+=int64(entries[index].value())}};return sum}
func main(){fmt.Printf("result=%d\n",run(uint64(len(os.Args))))}
