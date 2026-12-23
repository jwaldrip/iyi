// Java: array and collection indexing is bounds checked; Math.addExact checks totals, other integer arithmetic wraps.
import java.util.HashMap;
class Main {
  static long run(int n){HashMap<Integer,Integer> counts=new HashMap<>();for(int i=0;i<n;i++)counts.put(i,i);long sum=0;for(int k=0;k<n;k++)sum=Math.addExact(sum,counts.get(k));return sum;}
  public static void main(String[] args){System.out.println("result="+run(3_000_000));}
}
