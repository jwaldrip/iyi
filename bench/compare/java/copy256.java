// Java: array and collection indexing is bounds checked; Math.addExact checks totals, other integer arithmetic wraps.
class Main {
  static long run(int seed){byte[] source=new byte[256],target=new byte[256];for(int i=0;i<256;i++)source[i]=(byte)(i&255);long sum=0;for(int i=0;i<6_000_000;i++){int index=(i+seed)&255;source[index]=(byte)(i&255);System.arraycopy(source,0,target,0,256);sum=Math.addExact(sum,target[index]&255);}return sum;}
  public static void main(String[] args){System.out.println("result="+run(args.length+1));}
}
