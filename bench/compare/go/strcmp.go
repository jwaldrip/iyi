// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import ("fmt"; "os")
func makeString(group,variant,seed int) string {length:=group%48+1;changed:=(group+seed)%length;bytes:=make([]byte,length);for i:=0;i<length;i++ {b:=byte((group+i+seed)%26+65);if variant>=2&&i==changed {b=90};bytes[i]=b};return string(bytes)}
func run(seed int) int64 {strings:=[]string{};for i:=0;i<4096;i++ {strings=append(strings,makeString(i/4,i%4,seed))};var sum int64;for pass:=0;pass<10_000;pass++ {for i:=0;i<len(strings);i++ {for offset:=1;offset<=8;offset++ {if strings[i]==strings[(i+offset)&4095] {sum++}}}};return sum}
func main(){fmt.Printf("result=%d\n",run(len(os.Args)))}
