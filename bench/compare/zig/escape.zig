// ReleaseSafe and Debug check overflow and bounds; explicit wrapping is intentional.
const std=@import("std");
extern "c" fn printf([*:0]const u8, ...) c_int;
const Point=struct{x:u64,y:u64,fn sum(self:*const Point) u64{return self.x +% self.y;}};
pub fn main() !void {const a=std.heap.c_allocator;var total:u64=0;for(0..40_000_000)|i|{const p=try a.create(Point);p.*=.{.x=i,.y=i+%1};total^=p.sum()*%0x9E3779B97F4A7C15;a.destroy(p);}_=printf("result=%llu\n",total);}
