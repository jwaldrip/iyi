// Java: array and collection indexing is bounds checked; Math.addExact checks totals, other integer arithmetic wraps.
class Main {
  static class Point {long x,y;Point(long x,long y){this.x=x;this.y=y;}long sum(){return x+y;}}
  static long run(long count){long total=0;for(long index=0;index<count;index++){Point point=new Point(index,index+1);total^=point.sum()*0x9E3779B97F4A7C15L;}return total;}
  public static void main(String[] args){System.out.println("result="+Long.toUnsignedString(run(40_000_000L)));}
}
