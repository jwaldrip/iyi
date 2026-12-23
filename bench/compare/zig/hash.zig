// ReleaseSafe and Debug check overflow and bounds.
const std=@import("std");
extern "c" fn printf([*:0]const u8, ...) c_int;
pub fn main() !void {var counts=std.AutoHashMap(i32,i32).init(std.heap.page_allocator);defer counts.deinit();var i:i32=0;while(i<3_000_000):(i+=1) try counts.put(i,i);var sum:i64=0;i=0;while(i<3_000_000):(i+=1) sum+=counts.get(i).?;_=printf("result=%lld\n",sum);}
