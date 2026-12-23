// Java: array and collection indexing is bounds checked; Math.addExact checks totals, other integer arithmetic wraps.
import java.util.ArrayList;
class Main {
  static long run(int n){ArrayList<Integer> items=new ArrayList<>();for(int i=0;i<n;i++)items.add(i);long sum=0;for(int i=0;i<items.size();i++)sum=Math.addExact(sum,items.get(i));return sum;}
  public static void main(String[] args){System.out.println("result="+run(64_000_000));}
}
