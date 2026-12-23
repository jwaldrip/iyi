// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import "fmt"
type Node struct{left,right *Node}
func(n *Node) check() int {if n.left==nil||n.right==nil{return 1};return 1+n.left.check()+n.right.check()}
func makeTree(depth int)*Node{if depth==0{return &Node{}};return &Node{makeTree(depth-1),makeTree(depth-1)}}
func run() int64 {max_depth:=16; total:=int64(makeTree(max_depth+1).check()); longLived:=makeTree(max_depth); for depth:=4;depth<=max_depth;depth+=2 {iterations:=1 << (max_depth-depth+4);for i:=0;i<iterations;i++ {total+=int64(makeTree(depth).check())}}; return total+int64(longLived.check())}
func main(){fmt.Printf("result=%d\n",run())}
