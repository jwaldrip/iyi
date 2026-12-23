// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import "fmt"
func run(n int) int64 { items:=[]int32{}; for i:=0; i<n; i++ { items=append(items,int32(i)) }; var sum int64; for i:=0; i<len(items); i++ { sum+=int64(items[i]) }; return sum }
func main(){ fmt.Printf("result=%d\n", run(64_000_000)) }
