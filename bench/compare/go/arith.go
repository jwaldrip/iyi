// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import "fmt"
func run() int64 { var sum int64; for i:=0; i<300_000_000; i++ { sum += int64(i%7) }; return sum }
func main(){ fmt.Printf("result=%d\n", run()) }
