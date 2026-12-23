// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import ("fmt"; "os")
func run(seed int) int64 { source:=make([]byte,256); target:=make([]byte,256); for i:=0;i<256;i++ {source[i]=byte(i&255)}; var sum int64; for i:=0;i<6_000_000;i++ {index:=(i+seed)&255; source[index]=byte(i&255); copy(target,source); sum+=int64(target[index])}; return sum }
func main(){fmt.Printf("result=%d\n",run(len(os.Args)))}
