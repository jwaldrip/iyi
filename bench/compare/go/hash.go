// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import "fmt"
func run(n int) int64 { counts:=map[int32]int32{}; for i:=0; i<n; i++ { counts[int32(i)]=int32(i) }; var sum int64; for k:=0; k<n; k++ { sum+=int64(counts[int32(k)]) }; return sum }
func main(){fmt.Printf("result=%d\n",run(3_000_000))}
