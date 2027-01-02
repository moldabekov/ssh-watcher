const std = @import("std");
const posix = std.posix;
const SSHEvent = @import("event.zig").SSHEvent;
const json = @import("json.zig");

/// Cached hostname, resolved once on first access via gethostname(2).
/// Size comes from std.posix.HOST_NAME_MAX, which resolves via the target's
/// libc: 64 on Linux (glibc/musl) and 72 on macOS. posix.gethostname requires
/// the pointer to match that exact size.
var hostname_buf: [std.posix.HOST_NAME_MAX]u8 = undefined;
var hostname_len: usize = 0;
var hostname_resolved: bool = false;

pub fn getHostname() []const u8 {
    if (hostname_resolved) return hostname_buf[0..hostname_len];
    const name = posix.gethostname(&hostname_buf) catch {
        const fallback = "unknown";
        const fb_len = @min(fallback.len, hostname_buf.len);
        @memcpy(hostname_buf[0..fb_len], fallback[0..fb_len]);
        hostname_len = fb_len;
        hostname_resolved = true;
        return hostname_buf[0..hostname_len];
    };
    hostname_len = name.len;
    hostname_resolved = true;
    return hostname_buf[0..hostname_len];
}

pub fn expand(template_str: []const u8, ev: *const SSHEvent, buf: []u8) ![]const u8 {
    var stream = std.io.fixedBufferStream(buf);
    const writer = stream.writer();
    var i: usize = 0;

    while (i < template_str.len) {
        if (template_str[i] == '{') {
            if (findVarEnd(template_str, i + 1)) |end| {
                const var_name = template_str[i + 1 .. end];
                const pos_before = stream.pos;
                const brackets = needsBrackets(var_name, template_str[end + 1 ..], ev);
                if (brackets) try writer.writeByte('[');
                try writeVar(writer, var_name, ev);
                if (brackets) try writer.writeByte(']');
                i = end + 1;
                // If variable expanded to empty, skip a trailing '@'
                // so "{username}@{source_ip}" renders as just "{source_ip}"
                if (stream.pos == pos_before and i < template_str.len and template_str[i] == '@') {
                    i += 1;
                }
            } else {
                try writer.writeByte('{');
                i += 1;
            }
        } else {
            try writer.writeByte(template_str[i]);
            i += 1;
        }
    }
    return stream.getWritten();
}

/// Find closing `}` for a variable name. Returns null if the content between
/// `{` and `}` is not a valid identifier (contains non-alphanumeric/underscore chars).
/// This allows literal `{` in JSON templates to pass through.
fn findVarEnd(s: []const u8, start: usize) ?usize {
    var j = start;
    while (j < s.len) : (j += 1) {
        if (s[j] == '}') return j;
        if (!std.ascii.isAlphanumeric(s[j]) and s[j] != '_') return null;
    }
    return null;
}

/// "fd00::5:22" reads as a different address, so an IPv6 address directly
/// followed by the port is written as "[fd00::5]:22".
fn needsBrackets(var_name: []const u8, rest: []const u8, ev: *const SSHEvent) bool {
    return std.mem.eql(u8, var_name, "source_ip") and
        std.mem.startsWith(u8, rest, ":{source_port}") and ev.isIPv6();
}

fn writeVar(writer: anytype, name: []const u8, ev: *const SSHEvent) !void {
    if (std.mem.eql(u8, name, "event_type")) {
        try writer.writeAll(ev.event_type.toDisplayName());
        if (ev.repeated) |r| {
            try writer.print(" ({d} more", .{r.count});
            if (r.addresses > 1) try writer.print(" from {d}{s} addresses", .{ r.addresses, if (r.more_addresses) "+" else "" });
            try writer.writeByte(')');
        }
    } else if (std.mem.eql(u8, name, "count")) {
        try writer.print("{d}", .{if (ev.repeated) |r| r.count else 1});
    } else if (std.mem.eql(u8, name, "username")) {
        try writer.writeAll(ev.usernameSlice());
    } else if (std.mem.eql(u8, name, "source_ip")) {
        var ip_buf: [46]u8 = undefined;
        const ip_str = try ev.formatIP(&ip_buf);
        try writer.writeAll(ip_str);
    } else if (std.mem.eql(u8, name, "source_port")) {
        try writer.print("{d}", .{ev.source_port});
    } else if (std.mem.eql(u8, name, "timestamp")) {
        try writer.print("{d}", .{ev.timestamp});
    } else if (std.mem.eql(u8, name, "session_id")) {
        try writer.print("{d}", .{ev.session_id});
    } else if (std.mem.eql(u8, name, "pid")) {
        try writer.print("{d}", .{ev.pid});
    } else if (std.mem.eql(u8, name, "hostname")) {
        try writer.writeAll(getHostname());
    } else {
        try writer.writeByte('{');
        try writer.writeAll(name);
        try writer.writeByte('}');
    }
}

/// Text for an alert that sums up several failed logins.
pub fn summaryText(ev: *const SSHEvent, repeated: SSHEvent.Repeated, buf: []u8) ![]const u8 {
    var ip_buf: [46]u8 = undefined;
    const ip = try ev.formatIP(&ip_buf);
    if (repeated.addresses <= 1) {
        return std.fmt.bufPrint(buf, "{d} more failed login{s} from {s}", .{ repeated.count, if (repeated.count == 1) "" else "s", ip });
    }
    return std.fmt.bufPrint(buf, "{d} more failed logins from {d}{s} addresses, most from {s}", .{
        repeated.count, repeated.addresses, if (repeated.more_addresses) "+" else "", ip,
    });
}

/// Like expand but JSON-escapes all string variable values.
/// Use for webhook payload templates where output must be valid JSON.
pub fn expandJsonSafe(template_str: []const u8, ev: *const SSHEvent, buf: []u8) ![]const u8 {
    var stream = std.io.fixedBufferStream(buf);
    const writer = stream.writer();
    var i: usize = 0;

    while (i < template_str.len) {
        if (template_str[i] == '{') {
            if (findVarEnd(template_str, i + 1)) |end| {
                const var_name = template_str[i + 1 .. end];
                const brackets = needsBrackets(var_name, template_str[end + 1 ..], ev);
                if (brackets) try writer.writeByte('[');
                try writeVarJsonSafe(writer, var_name, ev);
                if (brackets) try writer.writeByte(']');
                i = end + 1;
            } else {
                try writer.writeByte('{');
                i += 1;
            }
        } else {
            try writer.writeByte(template_str[i]);
            i += 1;
        }
    }
    return stream.getWritten();
}

fn writeVarJsonSafe(writer: anytype, name: []const u8, ev: *const SSHEvent) !void {
    if (std.mem.eql(u8, name, "username")) {
        try json.writeEscaped(writer, ev.usernameSlice());
    } else if (std.mem.eql(u8, name, "source_ip")) {
        var ip_buf: [46]u8 = undefined;
        const ip_str = try ev.formatIP(&ip_buf);
        try json.writeEscaped(writer, ip_str);
    } else {
        // Non-string fields (event_type, port, pid, etc.) are safe as-is
        try writeVar(writer, name, ev);
    }
}

test "expandJsonSafe escapes username" {
    var ev = SSHEvent{};
    ev.setUsername("user\"with\\quotes");
    ev.event_type = .auth_failure;
    var buf: [256]u8 = undefined;
    const result = try expandJsonSafe("{\"user\": \"{username}\"}", &ev, &buf);
    try std.testing.expect(std.mem.indexOf(u8, result, "user\\\"with\\\\quotes") != null);
}

test "expand basic template" {
    var ev = SSHEvent{};
    ev.setUsername("root");
    ev.setIPv4(10, 0, 0, 1);
    ev.source_port = 54321;
    ev.event_type = .auth_success;

    var buf: [256]u8 = undefined;
    const result = try expand("{username}@{source_ip}:{source_port}", &ev, &buf);
    try std.testing.expectEqualStrings("root@10.0.0.1:54321", result);
}

test "expand event_type" {
    var ev = SSHEvent{};
    ev.event_type = .auth_failure;
    var buf: [256]u8 = undefined;
    const result = try expand("SSH: {event_type}", &ev, &buf);
    try std.testing.expectEqualStrings("SSH: Authentication Failed", result);
}

test "expand literal text" {
    var ev = SSHEvent{};
    var buf: [256]u8 = undefined;
    const result = try expand("Hello world", &ev, &buf);
    try std.testing.expectEqualStrings("Hello world", result);
}

test "expand empty username skips @" {
    var ev = SSHEvent{};
    ev.setIPv4(10, 0, 0, 1);
    // username is empty (default)
    var buf: [256]u8 = undefined;
    const result = try expand("{username}@{source_ip}", &ev, &buf);
    try std.testing.expectEqualStrings("10.0.0.1", result);
}

test "expand unknown var passed through" {
    var ev = SSHEvent{};
    var buf: [256]u8 = undefined;
    const result = try expand("{unknown}", &ev, &buf);
    try std.testing.expectEqualStrings("{unknown}", result);
}

test "expand brackets IPv6 only when a port follows" {
    var ev = SSHEvent{};
    ev.setUsername("root");
    ev.source_ip = .{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5 };
    ev.source_port = 54321;

    var buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("root@[fd00::5]:54321", try expand("{username}@{source_ip}:{source_port}", &ev, &buf));
    try std.testing.expectEqualStrings("root@fd00::5", try expand("{username}@{source_ip}", &ev, &buf));
    try std.testing.expectEqualStrings("from fd00::5: hi", try expand("from {source_ip}: hi", &ev, &buf));
    try std.testing.expectEqualStrings("{\"t\":\"[fd00::5]:54321\",\"ip\":\"fd00::5\"}", try expandJsonSafe("{\"t\":\"{source_ip}:{source_port}\",\"ip\":\"{source_ip}\"}", &ev, &buf));
}

test "summary of failed logins" {
    var ev = SSHEvent{ .event_type = .auth_failure };
    ev.setIPv4(203, 0, 113, 7);
    ev.setUsername("various users");
    ev.repeated = .{ .count = 37, .addresses = 1, .more_addresses = false };
    var buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("37 more failed logins from 203.0.113.7", try summaryText(&ev, ev.repeated.?, &buf));
    ev.repeated = .{ .count = 412, .addresses = 256, .more_addresses = true };
    try std.testing.expectEqualStrings("412 more failed logins from 256+ addresses, most from 203.0.113.7", try summaryText(&ev, ev.repeated.?, &buf));
    try std.testing.expectEqualStrings("SSH Authentication Failed (412 more from 256+ addresses): various users from 203.0.113.7, 412", try expand("SSH {event_type}: {username} from {source_ip}, {count}", &ev, &buf));
    ev.repeated = null;
    try std.testing.expectEqualStrings("Authentication Failed 1", try expand("{event_type} {count}", &ev, &buf));
}
