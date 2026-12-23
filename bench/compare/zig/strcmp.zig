// ReleaseSafe and Debug check overflow and bounds.
const std=@import("std");
extern "c" fn printf([*:0]const u8, ...) c_int;
extern "c" fn _NSGetArgc() *c_int;
pub fn main() !void {const a=std.heap.c_allocator;const seed:usize=@intCast(_NSGetArgc().*);var strings:std.ArrayList([]u8)=.empty;defer {for(strings.items)|s|a.free(s);strings.deinit(a);}for(0..4096)|i|{const g=i/4;const variant=i%4;const len=g%48+1;const changed=(g+seed)%len;const s=try a.alloc(u8,len);for(0..len)|j| {s[j]=@intCast((g+j+seed)%26+65);if(variant>=2 and j==changed)s[j]=90;}try strings.append(a,s);}var sum:i64=0;for(0..10_000)|_|{for(0..strings.items.len)|i|{for(1..9)|offset|{if(std.mem.eql(u8,strings.items[i],strings.items[(i+offset)&4095]))sum+=1;}}}_=printf("result=%lld\n",sum);}
