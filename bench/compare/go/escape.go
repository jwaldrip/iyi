// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import "fmt"
type Point struct{x,y uint64}
func(p *Point) sum() uint64{return p.x+p.y}
func run(count uint64) uint64 {var total uint64; for index:=uint64(0);index<count;index++ {point:=&Point{index,index+1};total^=point.sum()*0x9E3779B97F4A7C15};return total}
func main(){fmt.Printf("result=%d\n",run(40_000_000))}
