// Java: array and collection indexing is bounds checked; Math.addExact checks totals, other integer arithmetic wraps.
import java.util.ArrayList;
class Main {
  static long run(int seed){long sum=0;for(int i=0;i<10_000_000;i++){ArrayList<Integer> items=new ArrayList<>(8);for(int j=0;j<6;j++)items.add((i+j+seed)&255);for(int j=0;j<items.size();j++)sum=Math.addExact(sum,items.get(j));}return sum;}
  public static void main(String[] args){System.out.println("result="+run(args.length+1));}
}
