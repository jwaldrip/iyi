// Java: array and collection indexing is bounds checked; Math.addExact checks totals, other integer arithmetic wraps.
import java.util.ArrayList;
class Main {
  static boolean bit(ArrayList<Long> row,int value){return (row.get(value/64)&(1L<<(value&63)))!=0;}
  static long run(long seed){ArrayList<ArrayList<Long>> rows=new ArrayList<>();long state=seed;for(int r=0;r<512;r++){ArrayList<Long> row=new ArrayList<>();for(int word=0;word<64;word++){state=state*6364136223846793005L+1442695040888963407L;row.add(state);}rows.add(row);}long sum=0;for(int pass=0;pass<20;pass++)for(int r=0;r<rows.size();r++){ArrayList<Long> row=rows.get(r);for(int value=0;value<4096;value++){if(bit(row,value))sum=Math.addExact(sum,1);if(bit(row,(value+17)&4095))sum=Math.addExact(sum,1);if(bit(row,(value+257)&4095))sum=Math.addExact(sum,1);}}return sum;}
  public static void main(String[] args){System.out.println("result="+run(args.length+1));}
}
