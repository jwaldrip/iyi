// Java: array and collection indexing is bounds checked; Math.addExact checks totals, other integer arithmetic wraps.
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
class Main {
 static String makeString(int group,int variant,int seed){int length=group%48+1,changed=(group+seed)%length;byte[] bytes=new byte[length];for(int i=0;i<length;i++){int b=(group+i+seed)%26+65;if(variant>=2&&i==changed)b=90;bytes[i]=(byte)b;}return new String(bytes,StandardCharsets.US_ASCII);}
 static long run(int seed){ArrayList<String> strings=new ArrayList<>();for(int i=0;i<4096;i++)strings.add(makeString(i/4,i%4,seed));long sum=0;for(int pass=0;pass<10_000;pass++)for(int i=0;i<strings.size();i++)for(int offset=1;offset<=8;offset++)if(strings.get(i).equals(strings.get((i+offset)&4095)))sum=Math.addExact(sum,1);return sum;}
 public static void main(String[] args){System.out.println("result="+run(args.length+1));}
}
