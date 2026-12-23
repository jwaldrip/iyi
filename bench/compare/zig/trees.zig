// ReleaseSafe and Debug check overflow and bounds.
const std=@import("std");
extern "c" fn printf([*:0]const u8, ...) c_int;
const Node=struct {left:?*Node,right:?*Node,fn make(a:std.mem.Allocator,d:usize) !*Node {const n=try a.create(Node);n.*=if(d==0) .{.left=null,.right=null} else .{.left=try make(a,d-1),.right=try make(a,d-1)};return n;} fn check(self:*const Node) i32 {if(self.left) |left| {if(self.right)|right| return 1+left.check()+right.check();}return 1;} fn release(self:*Node,a:std.mem.Allocator) void {if(self.left)|left| left.release(a);if(self.right)|right| right.release(a);a.destroy(self);} };
fn checked(a:std.mem.Allocator,d:usize) !i64 {const n=try Node.make(a,d);defer n.release(a);return n.check();}
pub fn main() !void {const a=std.heap.c_allocator;var total=try checked(a,17);const long=try Node.make(a,16);defer long.release(a);var d:usize=4;while(d<=16):(d+=2){const count:usize=@as(usize,1)<<@as(u6,@intCast(16-d+4));for(0..count)|_| total+=try checked(a,d);}total+=long.check();_=printf("result=%lld\n",total);}
