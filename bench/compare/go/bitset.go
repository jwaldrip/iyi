// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import ("fmt"; "os")
func bit(row []uint64,value int) bool {return row[value/64] & (uint64(1)<<uint(value&63)) != 0}
func run(seed uint64) int64 { rows:=[][]uint64{}; state:=seed; for r:=0;r<512;r++ {row:=[]uint64{}; for word:=0;word<64;word++ {state=state*6364136223846793005+1442695040888963407; row=append(row,state)}; rows=append(rows,row)}; var sum int64; for pass:=0;pass<20;pass++ {for r:=0;r<len(rows);r++ {row:=rows[r]; for value:=0;value<4096;value++ {if bit(row,value){sum++}; if bit(row,(value+17)&4095){sum++}; if bit(row,(value+257)&4095){sum++}}}}; return sum }
func main(){fmt.Printf("result=%d\n",run(uint64(len(os.Args))))}
