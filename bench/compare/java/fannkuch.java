// Java: array and collection indexing is bounds checked; Math.addExact checks totals, other integer arithmetic wraps.
class Main {
 static String fannkuch(int n){int[] perm=new int[n],perm1=new int[n],count=new int[n];for(int i=0;i<n;i++)perm1[i]=i;int max=0,permCount=0,checksum=0,r=n;while(true){while(r!=1){count[r-1]=r;r--;}for(int i=0;i<n;i++)perm[i]=perm1[i];int flips=0,k=perm[0];while(k!=0){int k2=(k+1)/2;for(int i=0;i<k2;i++){int t=perm[i];perm[i]=perm[k-i];perm[k-i]=t;}flips++;k=perm[0];}if(flips>max)max=flips;checksum=Math.addExact(checksum,permCount%2==0?flips:-flips);while(true){if(r==n)return checksum+":"+max;int perm0=perm1[0];for(int i=0;i<r;i++)perm1[i]=perm1[i+1];perm1[r]=perm0;count[r]--;if(count[r]>0)break;r++;}permCount++;}}
 public static void main(String[] args){System.out.println("result="+fannkuch(10));}
}
