// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import ("fmt"; "os")
type HashNode struct { value int }
func run(seed int) int64 { keys:=[]*HashNode{}; missing:=[]*HashNode{}; table:=map[*HashNode]int32{}; for i:=0;i<200_000;i++ {node:=&HashNode{i+seed}; keys=append(keys,node); table[node]=int32(i)}; for i:=0;i<50_000;i++ {missing=append(missing,&HashNode{i+seed})}; var sum int64; for pass:=0;pass<240;pass++ {for i:=0;i<len(keys);i++ {sum+=int64(table[keys[i]])}; for i:=0;i<len(missing);i++ {if _,ok:=table[missing[i]];ok {sum++}}}; return sum }
func main(){fmt.Printf("result=%d\n",run(len(os.Args)))}
