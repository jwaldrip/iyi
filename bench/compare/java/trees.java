// Java: array and collection indexing is bounds checked; Math.addExact checks totals, other integer arithmetic wraps.
class Main {
  static class Node {Node left,right;Node(Node left,Node right){this.left=left;this.right=right;}int check(){if(left==null||right==null)return 1;return Math.addExact(1,Math.addExact(left.check(),right.check()));}}
  static Node make(int depth){if(depth==0)return new Node(null,null);return new Node(make(depth-1),make(depth-1));}
  static long run(){int max_depth=16;long total=make(max_depth+1).check();Node longLived=make(max_depth);for(int depth=4;depth<=max_depth;depth+=2){int iterations=1<<(max_depth-depth+4);for(int i=0;i<iterations;i++)total=Math.addExact(total,make(depth).check());}return Math.addExact(total,longLived.check());}
  public static void main(String[] args){System.out.println("result="+run());}
}
