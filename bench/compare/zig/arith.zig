// ReleaseSafe and Debug check overflow and bounds; explicit wrapping is intentional.
const std = @import("std");
extern "c" fn printf([*:0]const u8, ...) c_int;
pub fn main() void { var sum: i64 = 0; var i: i32 = 0; while (i < 300_000_000) : (i += 1) { sum += @mod(i, 7); } _ = printf("result=%lld\n", sum); }
