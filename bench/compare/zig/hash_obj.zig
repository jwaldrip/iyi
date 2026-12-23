// ReleaseSafe and Debug check overflow and bounds; keys use object identity.
const std=@import("std");
extern "c" fn printf([*:0]const u8, ...) c_int;
extern "c" fn _NSGetArgc() *c_int;
const Node=struct{value:i32};
pub fn main() !void {const a=std.heap.c_allocator;const seed:i32=_NSGetArgc().*;var keys:std.ArrayList(*Node)=.empty;var missing:std.ArrayList(*Node)=.empty;var table=std.AutoHashMap(*Node,i32).init(a);defer {for(keys.items)|n|a.destroy(n);for(missing.items)|n|a.destroy(n);keys.deinit(a);missing.deinit(a);table.deinit();}for(0..200_000)|i|{const node=try a.create(Node);node.*=.{.value=@as(i32,@intCast(i))+seed};try keys.append(a,node);try table.put(node,@intCast(i));}for(0..50_000)|i|{const node=try a.create(Node);node.*=.{.value=@as(i32,@intCast(i))+seed};try missing.append(a,node);}var sum:i64=0;for(0..240)|_|{for(keys.items)|node| sum+=table.get(node).?;for(missing.items)|node|{if(table.contains(node))sum+=1;}}_=printf("result=%lld\n",sum);}
