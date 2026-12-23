// ReleaseSafe and Debug check overflow and bounds; explicit wrapping is intentional.
const std = @import("std");
extern "c" fn printf([*:0]const u8, ...) c_int;
extern "c" fn _NSGetArgc() *c_int;
pub fn main() !void {const a=std.heap.page_allocator; var rows:std.ArrayList(std.ArrayList(u64))=.empty; defer {for (rows.items) |*r| r.deinit(a); rows.deinit(a);} var state:u64=@intCast(_NSGetArgc().*); for (0..512) |_| {var row:std.ArrayList(u64)=.empty; for (0..64) |_| {state=state *% 6364136223846793005 +% 1442695040888963407; try row.append(a,state);} try rows.append(a,row);} var sum:i64=0; for (0..20) |_| {for (rows.items) |row| {for (0..4096) |v| {for ([_]usize{v,(v+17)&4095,(v+257)&4095}) |x| {sum+=@intCast((row.items[x/64] >> @as(u6,@intCast(x&63)))&1);}}}} _=printf("result=%lld\n",sum);}
