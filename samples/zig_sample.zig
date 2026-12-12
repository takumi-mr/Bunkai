const std = @import("std");

pub const panic = std.debug.simple_panic;

export var index: usize = 1;

noinline fn byteAt(bytes: []const u8, offset: usize) u8 {
    return bytes[offset];
}

noinline fn digit(value: u8) error{InvalidDigit}!u8 {
    if (value < '0' or value > '9') return error.InvalidDigit;
    return value - '0';
}

pub fn main() u8 {
    const offset = @as(*volatile usize, &index).*;
    const bytes: []const u8 = if (offset & 1 == 0) "3" else "x7";
    return digit(byteAt(bytes, offset)) catch 1;
}
