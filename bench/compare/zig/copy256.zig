// ReleaseSafe and Debug check overflow and bounds; explicit wrapping is intentional.
const std = @import("std");
extern "c" fn printf([*:0]const u8, ...) c_int;
extern "c" fn _NSGetArgc() *c_int;
pub fn main() void { const seed = _NSGetArgc().*; var source: [256]u8 = undefined; var target: [256]u8 = @splat(0); for (&source, 0..) |*v,i| v.* = @intCast(i); var sum: i64 = 0; var i: i32 = 0; while (i < 6_000_000) : (i += 1) { const index: usize = @intCast((i + seed) & 255); source[index] = @intCast(i & 255); @memcpy(&target,&source); sum += target[index]; } _ = printf("result=%lld\n", sum); }
