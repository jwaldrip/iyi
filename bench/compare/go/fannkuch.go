// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import "fmt"
func fannkuch(n int) (int,int) { perm:=make([]int,n); perm1:=make([]int,n); count:=make([]int,n); for i:=0;i<n;i++ {perm1[i]=i}; maxFlips,permCount,checksum,r:=0,0,0,n; for {for r!=1 {count[r-1]=r;r--};for i:=0;i<n;i++ {perm[i]=perm1[i]};flips,k:=0,perm[0];for k!=0 {k2:=(k+1)/2;for i:=0;i<k2;i++ {perm[i],perm[k-i]=perm[k-i],perm[i]};flips++;k=perm[0]};if flips>maxFlips {maxFlips=flips};if permCount%2==0 {checksum+=flips} else {checksum-=flips};for {if r==n {return checksum,maxFlips};perm0:=perm1[0];for i:=0;i<r;i++ {perm1[i]=perm1[i+1]};perm1[r]=perm0;count[r]--;if count[r]>0 {break};r++};permCount++} }
func main(){checksum,max:=fannkuch(10);fmt.Printf("result=%d:%d\n",checksum,max)}
