const std = @import("std");
const builtin = @import("builtin");
const EventType = @import("../../event.zig").EventType;
const Context = @import("../backend.zig").Context;
const patterns = @import("../patterns.zig");
const follow = @import("../follow.zig");
const LogEvents = @import("../log_events.zig").LogEvents;

const c = @cImport({
    @cInclude("pwd.h");
});

/// Part of every system that has a journal. An absolute path, so that nothing
/// earlier in PATH can take its place. Used instead of libsystemd because that
/// library is not available to the static build.
pub const JOURNALCTL = "/usr/bin/journalctl";

pub fn run(ctx: *Context) !void {
    var reader = Reader{ .events = .{ .ctx = ctx, .backend = .journal }, .started_s = std.time.timestamp() };
    return follow.run("journal", ctx, &reader);
}

const Reader = struct {
    events: LogEvents,
    started_s: i64,
    runs: u32 = 0,
    /// Position of the last entry read, to continue from there.
    cursor_buf: [512]u8 = undefined,
    cursor_len: usize = 0,
    start_arg_buf: [600]u8 = undefined,
    args: [9][]const u8 = undefined,

    /// The first time only new entries. If journalctl ended unexpectedly, also
    /// what was logged in the meantime.
    pub fn command(self: *Reader) []const []const u8 {
        const first = self.runs == 0;
        self.runs +|= 1;
        const start_arg = (if (self.cursor_len > 0)
            std.fmt.bufPrint(&self.start_arg_buf, "--after-cursor={s}", .{self.cursor_buf[0..self.cursor_len]})
        else
            std.fmt.bufPrint(&self.start_arg_buf, "--since=@{d}", .{self.started_s})) catch "--lines=0";
        self.args = .{
            JOURNALCTL,
            "--follow",
            if (first) "--lines=0" else "--no-tail",
            if (first) "--quiet" else start_arg,
            "--quiet",
            "--output=json",
            "--output-fields=MESSAGE,_UID,_PID",
            // Match the process, not the unit: disconnect messages come from
            // per-session scopes (session-N.scope). sshd-session exists since
            // OpenSSH 9.8; before, sshd itself logs everything. Matches on the
            // same field are alternatives.
            "_COMM=sshd-session",
            "_COMM=sshd",
        };
        return &self.args;
    }

    pub fn line(self: *Reader, text: []const u8) void {
        var memory: [64 * 1024]u8 = undefined;
        var allocator = std.heap.FixedBufferAllocator.init(&memory);
        const entry = Entry.parse(allocator.allocator(), text) catch return self.events.ctx.parseMiss();
        if (entry.cursor.len <= self.cursor_buf.len) {
            @memcpy(self.cursor_buf[0..entry.cursor.len], entry.cursor);
            self.cursor_len = entry.cursor.len;
        }
        const parsed = patterns.parseMessage(entry.message);
        if (parsed) |result| {
            if (!trusted(result.event_type, result.username, entry.uid)) return;
        }
        self.events.handle(parsed, entry.pid);
    }
};

/// Fields that start with "_" are added by journald; a program cannot fake them.
const Entry = struct {
    message: []const u8,
    cursor: []const u8,
    uid: ?u32,
    pid: ?u32,

    fn parse(allocator: std.mem.Allocator, text: []const u8) !Entry {
        const Fields = struct {
            __CURSOR: std.json.Value = .null,
            MESSAGE: std.json.Value = .null,
            _UID: std.json.Value = .null,
            _PID: std.json.Value = .null,
        };
        const fields = try std.json.parseFromSliceLeaky(Fields, allocator, text, .{
            .ignore_unknown_fields = true,
            .duplicate_field_behavior = .use_first,
        });
        return .{
            // Anything but a string is binary or repeated: not from sshd
            .message = string(fields.MESSAGE) orelse return error.NoMessage,
            .cursor = string(fields.__CURSOR) orelse "",
            .uid = number(fields._UID),
            .pid = number(fields._PID),
        };
    }

    fn string(value: std.json.Value) ?[]const u8 {
        return if (value == .string) value.string else null;
    }

    fn number(value: std.json.Value) ?u32 {
        return std.fmt.parseInt(u32, string(value) orelse return null, 10) catch null;
    }
};

/// Anyone can name a program "sshd" and write to the journal. Login results are
/// logged by the root-owned part of sshd, the end of a session by the part that
/// runs as the user who logged in. So others can only end their own session.
fn trusted(event_type: EventType, username: []const u8, uid: ?u32) bool {
    const from = uid orelse return false;
    if (from == 0) return true;
    if (event_type != .disconnect or username.len == 0) return false;
    return mayEndSession(from, lookUp(username), isKnown(from), builtin.abi.isMusl());
}

/// The static build only knows users from /etc/passwd, not from LDAP and the
/// like. Their sessions do end, so accept an unknown name there, but only from
/// a sender who is just as unknown.
fn mayEndSession(sender: u32, named: User, sender_is_known: bool, only_local_users: bool) bool {
    return switch (named) {
        .uid => |owner| sender == owner,
        .unknown => only_local_users and !sender_is_known,
        .failed => false,
    };
}

const User = union(enum) { uid: u32, unknown, failed };

fn lookUp(username: []const u8) User {
    var name_buf: [256]u8 = undefined;
    const name = std.fmt.bufPrintZ(&name_buf, "{s}", .{username}) catch return .failed;
    var entry: c.struct_passwd = undefined;
    var found: ?*c.struct_passwd = null;
    var strings: [16 * 1024]u8 = undefined;
    if (c.getpwnam_r(name.ptr, &entry, &strings, strings.len, &found) != 0) return .failed;
    return if (found) |user| .{ .uid = user.pw_uid } else .unknown;
}

/// True also if the lookup fails: then the sender gets no benefit of the doubt.
fn isKnown(uid: u32) bool {
    var entry: c.struct_passwd = undefined;
    var found: ?*c.struct_passwd = null;
    var strings: [16 * 1024]u8 = undefined;
    if (c.getpwuid_r(uid, &entry, &strings, strings.len, &found) != 0) return true;
    return found != null;
}

fn testParse(text: []const u8) !Entry {
    const memory = struct {
        var buf: [16 * 1024]u8 = undefined;
    };
    var allocator = std.heap.FixedBufferAllocator.init(&memory.buf);
    return Entry.parse(allocator.allocator(), text);
}

test "journal entry" {
    const entry = try testParse(
        \\{"__CURSOR":"s=b","_UID":"0","_PID":"274","MESSAGE":"Accepted password for \"bob\" from ::1 port 2 ssh2","__SEQNUM":"3"}
    );
    try std.testing.expectEqualStrings("Accepted password for \"bob\" from ::1 port 2 ssh2", entry.message);
    try std.testing.expectEqualStrings("s=b", entry.cursor);
    try std.testing.expectEqual(0, entry.uid.?);
    try std.testing.expectEqual(274, entry.pid.?);
}

test "binary, repeated and missing messages are skipped" {
    for ([_][]const u8{
        \\{"MESSAGE":[65,99,99],"_UID":"0"}
        ,
        \\{"MESSAGE":["Accepted password for root from ::1 port 2 ssh2","x"],"_UID":"0"}
        ,
        \\{"_UID":"0"}
        ,
        \\{"MESSAGE":null,"_UID":"0"}
    }) |text| try std.testing.expectError(error.NoMessage, testParse(text));
}

test "login results are trusted only from root" {
    try std.testing.expect(trusted(.auth_success, "bob", 0));
    try std.testing.expect(!trusted(.auth_success, "bob", 1000));
    try std.testing.expect(!trusted(.auth_failure, "bob", null));
}

test "nobody can end the session of someone else" {
    try std.testing.expect(trusted(.disconnect, "root", 0));
    try std.testing.expect(!trusted(.disconnect, "root", 1000));
    try std.testing.expect(!trusted(.disconnect, "root", null));
    try std.testing.expect(!trusted(.disconnect, "", 1000));
    try std.testing.expect(!trusted(.disconnect, "no-such-user-here", 1000));

    const me = c.getpwuid(std.os.linux.getuid()) orelse return error.SkipZigTest;
    try std.testing.expect(trusted(.disconnect, std.mem.span(me.*.pw_name), std.os.linux.getuid()));
}

test "after a restart, journalctl continues where it ended" {
    var reader = Reader{ .events = undefined, .started_s = 1700000000 };
    try expectArg(&reader, "--lines=0");
    try expectArg(&reader, "--since=@1700000000"); // nothing read so far
    @memcpy(reader.cursor_buf[0..3], "s=b");
    reader.cursor_len = 3;
    try expectArg(&reader, "--after-cursor=s=b");
    try expectArg(&reader, "--no-tail");
}

fn expectArg(reader: *Reader, wanted: []const u8) !void {
    for (reader.command()) |arg| if (std.mem.eql(u8, arg, wanted)) return;
    return error.ArgumentMissing;
}

test "static build: unknown users may only be ended by unknown senders" {
    try std.testing.expect(mayEndSession(70001, .unknown, false, true));
    try std.testing.expect(!mayEndSession(1000, .unknown, true, true)); // local user
    try std.testing.expect(!mayEndSession(70001, .unknown, false, false)); // not static
    try std.testing.expect(!mayEndSession(70001, .{ .uid = 1000 }, false, true));
    try std.testing.expect(isKnown(0));
}
