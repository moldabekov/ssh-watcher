const std = @import("std");

/// Write `s` as the inside of a JSON string.
pub fn writeEscaped(writer: anytype, s: []const u8) !void {
    for (s) |c| {
        switch (c) {
            '"' => try writer.writeAll("\\\""),
            '\\' => try writer.writeAll("\\\\"),
            '\n' => try writer.writeAll("\\n"),
            '\r' => try writer.writeAll("\\r"),
            '\t' => try writer.writeAll("\\t"),
            0...8, 11, 12, 14...31 => try writer.print("\\u{x:0>4}", .{c}),
            else => try writer.writeByte(c),
        }
    }
}

test "escaped text is valid JSON" {
    var all: [128]u8 = undefined;
    for (&all, 0..) |*byte, i| byte.* = @intCast(i);
    var buf: [1024]u8 = undefined;
    var stream = std.io.fixedBufferStream(&buf);
    try stream.writer().writeByte('"');
    try writeEscaped(stream.writer(), &all);
    try stream.writer().writeByte('"');
    const parsed = try std.json.parseFromSlice([]const u8, std.testing.allocator, stream.getWritten(), .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings(&all, parsed.value);
}
