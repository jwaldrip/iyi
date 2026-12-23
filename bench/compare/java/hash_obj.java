// Java: array and collection indexing is bounds checked; Math.addExact checks totals, other integer arithmetic wraps.
import java.util.ArrayList;
import java.util.HashMap;
class Main {
  static class HashNode {int value;HashNode(int value){this.value=value;}}
  static long run(int seed){ArrayList<HashNode> keys=new ArrayList<>(), missing=new ArrayList<>();HashMap<HashNode,Integer> table=new HashMap<>();for(int i=0;i<200_000;i++){HashNode node=new HashNode(i+seed);keys.add(node);table.put(node,i);}for(int i=0;i<50_000;i++)missing.add(new HashNode(i+seed));long sum=0;for(int pass=0;pass<240;pass++){for(int i=0;i<keys.size();i++)sum=Math.addExact(sum,table.get(keys.get(i)));for(int i=0;i<missing.size();i++)if(table.containsKey(missing.get(i)))sum=Math.addExact(sum,1);}return sum;}
  public static void main(String[] args){System.out.println("result="+run(args.length+1));}
}
