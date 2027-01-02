const std = @import("std");
const event = @import("../event.zig");
const SSHEvent = event.SSHEvent;
const Context = @import("backend.zig").Context;
const ParseResult = @import("patterns.zig").ParseResult;
const ip = @import("ip.zig");

/// Turns parsed sshd log messages into events, for every log-based backend.
pub const LogEvents = struct {
    ctx: *Context,
    backend: event.Backend,
    /// Connections with a reported failed attempt, so that the line closing
    /// them is not counted as another failed login.
    failed: [64]?Connection = @splat(null),
    next: usize = 0,

    const Connection = struct { ip: [16]u8, port: u16, pid: u32 };

    /// `pid` overrides the one found in the log line.
    pub fn handle(self: *LogEvents, parsed: ?ParseResult, pid: ?u32) void {
        const result = parsed orelse return self.ctx.parseMiss();
        var ev = SSHEvent{ .backend = self.backend, .event_type = result.event_type };
        ev.timestamp = @intCast(@max(@as(i128, 0), std.time.nanoTimestamp()));
        ev.setUsername(result.username);
        ev.pid = pid orelse result.pid orelse 0;
        ev.session_id = ev.pid;
        if (result.port) |port| ev.source_port = std.fmt.parseInt(u16, port, 10) catch 0;
        ip.parseIPInto(result.ip, &ev.source_ip);

        if (ev.event_type == .auth_failure) {
            const connection = Connection{ .ip = ev.source_ip, .port = ev.source_port, .pid = ev.pid };
            if (!result.closes_connection) {
                self.failed[self.next % self.failed.len] = connection;
                self.next +%= 1;
            } else if (self.takeReported(connection)) {
                ev.event_type = .disconnect;
            }
        }
        self.ctx.emit(ev);
    }

    /// Forgets the connection again: its port and pid can be reused.
    fn takeReported(self: *LogEvents, connection: Connection) bool {
        var found = false;
        for (&self.failed) |*known| {
            if (known.*) |k| if (std.meta.eql(k, connection)) {
                known.* = null;
                found = true;
            };
        }
        return found;
    }
};

const patterns = @import("patterns.zig");
const BroadcastBuffer = @import("../ring_buffer.zig").BroadcastBuffer;
const Config = @import("../config.zig").Config;

test "a wrong password and the closing line are one failed login" {
    var ring = try BroadcastBuffer(SSHEvent).init(std.testing.allocator, 16);
    defer ring.deinit();
    var stop = std.atomic.Value(bool).init(false);
    const config = Config{};
    var ctx = Context{ .ring = &ring, .config = &config, .should_stop = &stop };
    var out = ring.consumer();
    var log = LogEvents{ .ctx = &ctx, .backend = .journal };

    log.handle(patterns.parseMessage("Failed password for invalid user bob from 2001:db8::7 port 41 ssh2"), 9);
    log.handle(patterns.parseMessage("Connection closed by invalid user bob 2001:db8::7 port 41 [preauth]"), 9);
    log.handle(patterns.parseMessage("Connection closed by invalid user eve 2001:db8::7 port 42 [preauth]"), 10);

    try std.testing.expectEqual(event.EventType.auth_failure, out.pop().?.event_type);
    try std.testing.expectEqual(event.EventType.disconnect, out.pop().?.event_type);
    const only_closing = out.pop().?;
    try std.testing.expectEqual(event.EventType.auth_failure, only_closing.event_type);
    try std.testing.expectEqualStrings("eve", only_closing.usernameSlice());
    try std.testing.expectEqual(10, only_closing.pid);
}

test "reusing the port of an earlier failed login does not hide new ones" {
    var ring = try BroadcastBuffer(SSHEvent).init(std.testing.allocator, 16);
    defer ring.deinit();
    var stop = std.atomic.Value(bool).init(false);
    const config = Config{};
    var ctx = Context{ .ring = &ring, .config = &config, .should_stop = &stop };
    var out = ring.consumer();
    var log = LogEvents{ .ctx = &ctx, .backend = .journal };

    log.handle(patterns.parseMessage("Failed password for root from 192.0.2.7 port 41 ssh2"), 9);
    log.handle(patterns.parseMessage("Connection closed by authenticating user root 192.0.2.7 port 41 [preauth]"), 9);
    log.handle(patterns.parseMessage("Connection closed by authenticating user root 192.0.2.7 port 41 [preauth]"), 10);
    _ = out.pop();
    _ = out.pop();
    try std.testing.expectEqual(event.EventType.auth_failure, out.pop().?.event_type);
}
