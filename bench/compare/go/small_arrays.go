// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import ("fmt"; "os")
func run(seed int) int64 { var sum int64; for i:=0;i<10_000_000;i++ {items:=make([]int32,0,8); for j:=0;j<6;j++ {items=append(items,int32((i+j+seed)&255))}; for j:=0;j<len(items);j++ {sum+=int64(items[j])}}; return sum }
func main(){fmt.Printf("result=%d\n",run(len(os.Args)))}
