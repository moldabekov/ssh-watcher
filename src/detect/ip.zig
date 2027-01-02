const std = @import("std");

/// Parse an address into 16 bytes, with IPv4 stored v4-mapped. Input that is
/// not an address leaves 0.0.0.0.
pub fn parseIPInto(ip_str: []const u8, out: *[16]u8) void {
    out.* = [_]u8{0} ** 16;
    out[10] = 0xff;
    out[11] = 0xff;
    if (std.mem.indexOfScalar(u8, ip_str, ':') != null) {
        // Link-local addresses carry an interface name: fe80::1%eth0
        const zone = std.mem.indexOfScalar(u8, ip_str, '%') orelse ip_str.len;
        const parsed = std.net.Ip6Address.parse(ip_str[0..zone], 0) catch return;
        out.* = parsed.sa.addr;
        return;
    }
    var octets: [4]u8 = .{ 0, 0, 0, 0 };
    var idx: usize = 0;
    // Accumulate in u32 and clamp to 255 each step: input is attacker-
    // controlled (sshd log line / utmpx ut_host), so a long numeric run
    // would otherwise overflow a u16 accumulator.
    var cur: u32 = 0;
    for (ip_str) |ch| {
        if (ch == '.') {
            if (idx < 4) {
                octets[idx] = @intCast(cur);
                idx += 1;
                cur = 0;
            }
        } else if (ch >= '0' and ch <= '9') {
            const next = cur * 10 + (ch - '0');
            cur = if (next > 255) 255 else next;
        }
    }
    if (idx < 4) octets[idx] = @intCast(cur);
    out[12] = octets[0];
    out[13] = octets[1];
    out[14] = octets[2];
    out[15] = octets[3];
}

test "parseIPInto" {
    var ip: [16]u8 = undefined;
    parseIPInto("192.168.1.100", &ip);
    try std.testing.expectEqual(@as(u8, 192), ip[12]);
    try std.testing.expectEqual(@as(u8, 168), ip[13]);
    try std.testing.expectEqual(@as(u8, 1), ip[14]);
    try std.testing.expectEqual(@as(u8, 100), ip[15]);
}

test "parseIPInto clamps long numeric runs without overflow" {
    var ip: [16]u8 = undefined;
    // 5+ digit run used to overflow u16 accumulator (panic in Debug,
    // silent wrap in ReleaseSmall). Now clamps to 255 per octet.
    parseIPInto("66666", &ip);
    try std.testing.expectEqual(@as(u8, 255), ip[12]);
    try std.testing.expectEqual(@as(u8, 0), ip[13]);
    parseIPInto("999999999.0.0.0", &ip);
    try std.testing.expectEqual(@as(u8, 255), ip[12]);
    try std.testing.expectEqual(@as(u8, 0), ip[13]);
}

test "parseIPInto non-numeric hostname yields zero" {
    var ip: [16]u8 = undefined;
    parseIPInto("example.com", &ip);
    try std.testing.expectEqual(@as(u8, 0), ip[12]);
    try std.testing.expectEqual(@as(u8, 0), ip[13]);
    try std.testing.expectEqual(@as(u8, 0), ip[14]);
    try std.testing.expectEqual(@as(u8, 0), ip[15]);
}

test "parseIPInto IPv6" {
    var ip: [16]u8 = undefined;
    parseIPInto("2001:db8::ff00:42:8329", &ip);
    try std.testing.expectEqual([16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0xff, 0, 0, 0x42, 0x83, 0x29 }, ip);
    parseIPInto("::1", &ip);
    try std.testing.expectEqual([_]u8{0} ** 15 ++ [_]u8{1}, ip);
}

test "parseIPInto IPv6 link-local drops the interface name" {
    var ip: [16]u8 = undefined;
    parseIPInto("fe80::1%enp5s0", &ip);
    try std.testing.expectEqual([_]u8{ 0xfe, 0x80 } ++ [_]u8{0} ** 13 ++ [_]u8{1}, ip);
}

test "parseIPInto IPv4-mapped IPv6 is stored as IPv4" {
    var mapped: [16]u8 = undefined;
    var plain: [16]u8 = undefined;
    parseIPInto("::ffff:192.0.2.7", &mapped);
    parseIPInto("192.0.2.7", &plain);
    try std.testing.expectEqual(plain, mapped);
}

test "parseIPInto malformed IPv6 yields no address" {
    var ip: [16]u8 = undefined;
    var none: [16]u8 = undefined;
    parseIPInto("0.0.0.0", &none);
    for ([_][]const u8{ "fd00::zz", "1:2:3", ":", "2001:db8::1::2", "host:22", "12345::" }) |bad| {
        parseIPInto(bad, &ip);
        try std.testing.expectEqual(none, ip);
    }
}
