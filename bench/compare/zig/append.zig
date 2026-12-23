// ReleaseSafe and Debug check overflow and bounds; explicit wrapping is intentional.
const std = @import("std");
extern "c" fn printf([*:0]const u8, ...) c_int;
pub fn main() !void { const alloc = std.heap.page_allocator; var items: std.ArrayList(i32) = .empty; defer items.deinit(alloc); var i: i32 = 0; while (i < 64_000_000) : (i += 1) { try items.append(alloc, i); } var sum: i64 = 0; for (items.items) |v| { sum += v; } _ = printf("result=%lld\n", sum); }
