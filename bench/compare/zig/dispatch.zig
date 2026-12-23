// ReleaseSafe and Debug check overflow and bounds; the generator explicitly wraps.
const std=@import("std");
extern "c" fn printf([*:0]const u8, ...) c_int;
extern "c" fn _NSGetArgc() *c_int;
fn value0(_: *const Entry) i32 {return 0;}
fn value1(_: *const Entry) i32 {return 1;}
fn value2(_: *const Entry) i32 {return 2;}
fn value3(_: *const Entry) i32 {return 3;}
fn value4(_: *const Entry) i32 {return 4;}
fn value5(_: *const Entry) i32 {return 5;}
fn value6(_: *const Entry) i32 {return 6;}
fn value7(_: *const Entry) i32 {return 7;}
fn value8(_: *const Entry) i32 {return 8;}
fn value9(_: *const Entry) i32 {return 9;}
fn value10(_: *const Entry) i32 {return 10;}
fn value11(_: *const Entry) i32 {return 11;}
fn value12(_: *const Entry) i32 {return 12;}
fn value13(_: *const Entry) i32 {return 13;}
fn value14(_: *const Entry) i32 {return 14;}
fn value15(_: *const Entry) i32 {return 15;}
fn value16(_: *const Entry) i32 {return 16;}
fn value17(_: *const Entry) i32 {return 17;}
fn value18(_: *const Entry) i32 {return 18;}
fn value19(_: *const Entry) i32 {return 19;}
fn value20(_: *const Entry) i32 {return 20;}
fn value21(_: *const Entry) i32 {return 21;}
fn value22(_: *const Entry) i32 {return 22;}
fn value23(_: *const Entry) i32 {return 23;}
const Entry=struct{value:*const fn(*const Entry) i32};
pub fn main() !void {const a=std.heap.c_allocator;const functions=[_]*const fn(*const Entry)i32{value0,value1,value2,value3,value4,value5,value6,value7,value8,value9,value10,value11,value12,value13,value14,value15,value16,value17,value18,value19,value20,value21,value22,value23};var entries:std.ArrayList(*Entry)=.empty;defer {for(entries.items)|e|a.destroy(e);entries.deinit(a);}var state:u64=@intCast(_NSGetArgc().*);for(0..4096)|_|{state=(state *% 1664525 +% 1013904223)&0xffffffff;const e=try a.create(Entry);e.*=.{.value=functions[@intCast((state>>16)%24)]};try entries.append(a,e);}var sum:i64=0;for(0..90_000)|_|{for(entries.items)|e|sum+=e.value(e);}_=printf("result=%lld\n",sum);}
