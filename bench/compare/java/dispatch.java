// Java: array and collection indexing is bounds checked; Math.addExact checks totals, other integer arithmetic wraps.
import java.util.ArrayList;
class Main {
 interface Dispatch {int value();}
 static class D0 implements Dispatch {public int value(){return 0;}}
 static class D1 implements Dispatch {public int value(){return 1;}}
 static class D2 implements Dispatch {public int value(){return 2;}}
 static class D3 implements Dispatch {public int value(){return 3;}}
 static class D4 implements Dispatch {public int value(){return 4;}}
 static class D5 implements Dispatch {public int value(){return 5;}}
 static class D6 implements Dispatch {public int value(){return 6;}}
 static class D7 implements Dispatch {public int value(){return 7;}}
 static class D8 implements Dispatch {public int value(){return 8;}}
 static class D9 implements Dispatch {public int value(){return 9;}}
 static class D10 implements Dispatch {public int value(){return 10;}}
 static class D11 implements Dispatch {public int value(){return 11;}}
 static class D12 implements Dispatch {public int value(){return 12;}}
 static class D13 implements Dispatch {public int value(){return 13;}}
 static class D14 implements Dispatch {public int value(){return 14;}}
 static class D15 implements Dispatch {public int value(){return 15;}}
 static class D16 implements Dispatch {public int value(){return 16;}}
 static class D17 implements Dispatch {public int value(){return 17;}}
 static class D18 implements Dispatch {public int value(){return 18;}}
 static class D19 implements Dispatch {public int value(){return 19;}}
 static class D20 implements Dispatch {public int value(){return 20;}}
 static class D21 implements Dispatch {public int value(){return 21;}}
 static class D22 implements Dispatch {public int value(){return 22;}}
 static class D23 implements Dispatch {public int value(){return 23;}}
 static Dispatch makeDispatch(int n){switch(n){case 0:return new D0();case 1:return new D1();case 2:return new D2();case 3:return new D3();case 4:return new D4();case 5:return new D5();case 6:return new D6();case 7:return new D7();case 8:return new D8();case 9:return new D9();case 10:return new D10();case 11:return new D11();case 12:return new D12();case 13:return new D13();case 14:return new D14();case 15:return new D15();case 16:return new D16();case 17:return new D17();case 18:return new D18();case 19:return new D19();case 20:return new D20();case 21:return new D21();case 22:return new D22();default:return new D23();}}
 static long run(long seed){ArrayList<Dispatch> entries=new ArrayList<>();long state=seed;for(int i=0;i<4096;i++){state=(state*1664525L+1013904223L)&0xffffffffL;entries.add(makeDispatch((int)((state>>>16)%24)));}long sum=0;for(int pass=0;pass<90_000;pass++)for(int i=0;i<entries.size();i++)sum=Math.addExact(sum,entries.get(i).value());return sum;}
 public static void main(String[] args){System.out.println("result="+run(args.length+1));}
}
