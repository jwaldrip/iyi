// Java: array and collection indexing is bounds checked; Math.addExact checks totals, other integer arithmetic wraps.
class Main {
  static long run() {long sum=0;for(int i=0;i<300_000_000;i++)sum=Math.addExact(sum,i%7);return sum;}
  public static void main(String[] args){System.out.println("result="+run());}
}
