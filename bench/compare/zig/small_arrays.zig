// ReleaseSafe and Debug check overflow and bounds; explicit wrapping is intentional.
const std = @import("std");
extern "c" fn printf([*:0]const u8, ...) c_int;
extern "c" fn _NSGetArgc() *c_int;
pub fn main() !void {const a=std.heap.c_allocator;const seed:usize=@intCast(_NSGetArgc().*);var sum:i64=0;for (0..10_000_000) |i| {var items:std.ArrayList(i32)=.empty; defer items.deinit(a);try items.ensureTotalCapacity(a,8);for (0..6) |j| try items.append(a,@intCast((i+j+seed)&255));for (items.items) |v| sum+=v;} _=printf("result=%lld\n",sum);}
