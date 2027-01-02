const std = @import("std");
const SSHEvent = @import("../event.zig").SSHEvent;
const Config = @import("../config.zig").Config;
const clock = @import("../clock.zig");
const sink = @import("sink.zig");

const WINDOW_NS: u64 = 60 * std.time.ns_per_s;
const MAX_WINDOW_NS: u64 = 60 * 60 * std.time.ns_per_s;

/// Addresses whose first failed login is alerted immediately, per window. Under
/// an attack from many addresses the rest only shows up in the summary.
const MAX_IMMEDIATE = 5;

/// Turns events into alerts for the sinks that interrupt people. Groups failed
/// logins: bots try thousands a day, and one alert each would bury the rest.
pub const Alerts = struct {
    sink_ctx: *sink.SinkContext,
    which: Which = .all,
    failures: FailureGroups = .{},

    /// A slow sink handles logins separately, so that nothing delays them.
    pub const Which = enum { all, logins, all_but_logins };

    /// The next thing to alert about, or null if there is nothing right now.
    pub fn next(self: *Alerts, now_ns: u64) ?SSHEvent {
        if (self.failures.takeSummary(now_ns)) |summary| return summary;
        while (self.sink_ctx.consumer.pop()) |ev| {
            const is_login = ev.event_type == .auth_success;
            switch (self.which) {
                .all => {},
                .logins => if (!is_login) continue,
                .all_but_logins => if (is_login) continue,
            }
            if (!sink.shouldNotify(self.sink_ctx.config, ev.event_type)) continue;
            if (ev.event_type == .auth_failure and self.sink_ctx.config.group_auth_failures and
                !self.failures.admit(&ev, now_ns)) continue;
            return ev;
        }
        return null;
    }
};

/// Lets the first failed login of an address through and counts the others for
/// a summary. Summaries get rarer while an attack goes on: after 1 minute, then
/// 2, 4, ... up to an hour. A window without any failure starts over.
pub const FailureGroups = struct {
    window_ns: u64 = WINDOW_NS,
    window_end: ?u64 = null,
    immediate: usize = 0,
    /// Addresses alerted in this window or active in the previous one.
    known: [256]Address = undefined,
    known_len: usize = 0,
    held: u32 = 0,
    username: ?[64]u8 = null,
    mixed_usernames: bool = false,
    last: SSHEvent = .{},

    const Address = struct { ip: [16]u8, held: u32, active: bool };

    /// Returns true to alert now, false if the event was added to the summary.
    pub fn admit(self: *FailureGroups, ev: *const SSHEvent, now_ns: u64) bool {
        if (self.window_end == null) self.window_end = now_ns + self.window_ns;
        const seen = for (self.known[0..self.known_len]) |*address| {
            if (std.mem.eql(u8, &address.ip, &ev.source_ip)) break address;
        } else null;

        if (seen == null and self.immediate < MAX_IMMEDIATE) {
            self.immediate += 1;
            self.remember(.{ .ip = ev.source_ip, .held = 0, .active = true });
            return true;
        }
        if (seen) |address| {
            address.held += 1;
            address.active = true;
        } else self.remember(.{ .ip = ev.source_ip, .held = 1, .active = true });
        self.held += 1;
        if (self.username) |name| {
            if (!std.mem.eql(u8, &name, &ev.username)) self.mixed_usernames = true;
        } else self.username = ev.username;
        self.last = ev.*;
        return false;
    }

    /// At the end of a window: the summary of what was held back, if anything.
    pub fn takeSummary(self: *FailureGroups, now_ns: u64) ?SSHEvent {
        const end = self.window_end orelse return null;
        if (now_ns < end) return null;
        const summary = self.summarize();
        if (self.held == 0 and self.immediate == 0) {
            self.* = .{};
        } else {
            self.startNextWindow(now_ns);
        }
        return summary;
    }

    /// What was held back so far, without waiting for the end of the window.
    pub fn summarize(self: *const FailureGroups) ?SSHEvent {
        if (self.held == 0) return null;
        var addresses: u32 = 0;
        var top: usize = 0;
        for (self.known[0..self.known_len], 0..) |address, i| {
            if (address.held == 0) continue;
            addresses += 1;
            if (address.held > self.known[top].held) top = i;
        }
        var summary = self.last;
        summary.source_ip = self.known[top].ip;
        summary.source_port = 0;
        summary.repeated = .{
            .count = self.held,
            .addresses = addresses,
            .more_addresses = self.known_len == self.known.len,
        };
        if (self.mixed_usernames) summary.setUsername("various users");
        return summary;
    }

    fn remember(self: *FailureGroups, address: Address) void {
        if (self.known_len == self.known.len) return;
        self.known[self.known_len] = address;
        self.known_len += 1;
    }

    /// Addresses that were active stay known: no new immediate alert for them.
    fn startNextWindow(self: *FailureGroups, now_ns: u64) void {
        var kept: usize = 0;
        for (self.known[0..self.known_len]) |address| {
            if (!address.active) continue;
            self.known[kept] = .{ .ip = address.ip, .held = 0, .active = false };
            kept += 1;
        }
        // Leave room for new addresses after an attack from very many
        self.known_len = @min(kept, self.known.len / 2);
        self.window_ns = @min(self.window_ns * 2, MAX_WINDOW_NS);
        self.window_end = now_ns + self.window_ns;
        self.immediate = 0;
        self.held = 0;
        self.username = null;
        self.mixed_usernames = false;
    }
};

/// Collects alerts while a slow sink is busy, and hands out logins first.
/// Collecting often matters: events wait in a buffer that is overwritten when
/// it is full, which a flood of connections could do on purpose.
pub const AlertQueue = struct {
    source: Alerts,
    logins: Fifo = .{},
    others: Fifo = .{},

    pub fn collect(self: *AlertQueue, now_ns: u64) void {
        while (self.source.next(now_ns)) |ev| self.add(ev);
    }

    /// For waiting loops: keep collecting while something else takes time.
    pub fn idle(self: *AlertQueue) void {
        self.collect(clock.monotonic());
    }

    /// Last call before shutdown: includes failed logins counted so far.
    pub fn collectRest(self: *AlertQueue, now_ns: u64) void {
        self.collect(now_ns);
        if (self.source.failures.summarize()) |summary| self.add(summary);
    }

    pub fn pop(self: *AlertQueue) ?SSHEvent {
        return self.logins.pop() orelse self.others.pop();
    }

    /// Like pop(), but skips connections and disconnects: with many of them
    /// waiting, they would hold up the shutdown.
    pub fn popForShutdown(self: *AlertQueue) ?SSHEvent {
        while (self.pop()) |ev| {
            if (ev.event_type == .auth_success or ev.event_type == .auth_failure) return ev;
        }
        return null;
    }

    fn add(self: *AlertQueue, ev: SSHEvent) void {
        switch (ev.event_type) {
            .auth_success => self.logins.push(ev),
            .auth_failure => self.others.push(ev),
            // Leave room for failed logins
            .connection, .disconnect => if (self.others.len < Fifo.CAPACITY / 2) self.others.push(ev),
        }
    }

    const Fifo = struct {
        const CAPACITY = 256;
        items: [CAPACITY]SSHEvent = undefined,
        start: usize = 0,
        len: usize = 0,

        fn push(self: *Fifo, ev: SSHEvent) void {
            if (self.len == CAPACITY) {
                std.log.err("alert queue full, dropping the oldest {s} alert", .{self.items[self.start].event_type.toString()});
                _ = self.pop();
            }
            self.items[(self.start + self.len) % CAPACITY] = ev;
            self.len += 1;
        }

        fn pop(self: *Fifo) ?SSHEvent {
            if (self.len == 0) return null;
            const ev = self.items[self.start];
            self.start = (self.start + 1) % CAPACITY;
            self.len -= 1;
            return ev;
        }
    };
};

/// Keeps connections and disconnects, which bots cause in large numbers, from
/// spawning a popup each. Logins are never dropped; failed logins are limited
/// by grouping, unless that is turned off.
pub const PopupCooldown = struct {
    /// When the last popup was done, which can take seconds.
    last_ns: ?u64 = null,

    const MIN_GAP_NS: u64 = 200 * std.time.ns_per_ms;

    pub fn allows(self: *const PopupCooldown, config: *const Config, ev: *const SSHEvent, now_ns: u64) bool {
        const always = switch (ev.event_type) {
            .auth_success => true,
            .auth_failure => config.group_auth_failures,
            .connection, .disconnect => false,
        };
        if (always) return true;
        const last = self.last_ns orelse return true;
        return now_ns -| last >= MIN_GAP_NS;
    }

    pub fn shown(self: *PopupCooldown, now_ns: u64) void {
        self.last_ns = now_ns;
    }
};

const BroadcastBuffer = @import("../ring_buffer.zig").BroadcastBuffer;
const EventType = @import("../event.zig").EventType;
const second: u64 = std.time.ns_per_s;

fn testEvent(kind: EventType, host: u8, user: []const u8) SSHEvent {
    var ev = SSHEvent{ .event_type = kind, .source_port = 41 };
    ev.setIPv4(192, 0, 2, host);
    ev.setUsername(user);
    return ev;
}

test "first failure of an address is alerted, the rest summed up" {
    var groups = FailureGroups{};
    try std.testing.expect(groups.admit(&testEvent(.auth_failure, 7, "root"), 0));
    for (0..37) |_| try std.testing.expect(!groups.admit(&testEvent(.auth_failure, 7, "root"), second));
    try std.testing.expectEqual(null, groups.takeSummary(59 * second));

    const summary = groups.takeSummary(60 * second).?;
    try std.testing.expectEqual(37, summary.repeated.?.count);
    try std.testing.expectEqual(1, summary.repeated.?.addresses);
    try std.testing.expectEqualStrings("root", summary.usernameSlice());
    var buf: [46]u8 = undefined;
    try std.testing.expectEqualStrings("192.0.2.7", try summary.formatIP(&buf));
}

test "a lasting attack gets ever fewer summaries and no new first alerts" {
    var groups = FailureGroups{};
    var alerts: usize = 0;
    var t: u64 = 0;
    const day = 24 * 60 * 60 * second;
    while (t < day) : (t += 2 * second) {
        if (groups.takeSummary(t) != null) alerts += 1;
        if (groups.admit(&testEvent(.auth_failure, 7, "root"), t)) alerts += 1;
    }
    try std.testing.expect(alerts >= 24 and alerts <= 32);
}

test "an attack from many addresses is limited as well" {
    var groups = FailureGroups{};
    var immediate: usize = 0;
    for (0..100) |i| {
        if (groups.admit(&testEvent(.auth_failure, @intCast(i), if (i % 2 == 0) "root" else "admin"), second)) immediate += 1;
    }
    try std.testing.expectEqual(MAX_IMMEDIATE, immediate);
    const summary = groups.takeSummary(100 * second).?;
    try std.testing.expectEqual(95, summary.repeated.?.count);
    try std.testing.expectEqual(95, summary.repeated.?.addresses);
    try std.testing.expectEqualStrings("various users", summary.usernameSlice());
}

test "more addresses than can be tracked are still counted" {
    var groups = FailureGroups{};
    var ev = testEvent(.auth_failure, 1, "root");
    for (0..1000) |i| {
        ev.setIPv4(10, 0, @intCast(i / 256), @intCast(i % 256));
        _ = groups.admit(&ev, 0);
    }
    const summary = groups.takeSummary(60 * second).?;
    try std.testing.expectEqual(995, summary.repeated.?.count);
    try std.testing.expect(summary.repeated.?.more_addresses);
}

test "after a quiet window an address is alerted immediately again" {
    var groups = FailureGroups{};
    try std.testing.expect(groups.admit(&testEvent(.auth_failure, 7, "root"), 0));
    try std.testing.expectEqual(null, groups.takeSummary(61 * second)); // next window: 2 minutes
    try std.testing.expectEqual(null, groups.takeSummary(182 * second)); // nothing happened in it
    try std.testing.expect(groups.admit(&testEvent(.auth_failure, 7, "root"), 183 * second));
}

fn testAlerts(ring: *BroadcastBuffer(SSHEvent), config: *const Config, which: Alerts.Which, kinds: []const EventType) ![]const EventType {
    var stop = std.atomic.Value(bool).init(false);
    var ctx = sink.SinkContext{ .consumer = ring.consumer(), .config = config, .should_stop = &stop };
    var alerts = Alerts{ .sink_ctx = &ctx, .which = which };
    for (kinds) |kind| ring.push(testEvent(kind, 7, "root"));
    var out: std.ArrayList(EventType) = .empty;
    while (alerts.next(0)) |ev| try out.append(std.testing.allocator, ev.event_type);
    return out.toOwnedSlice(std.testing.allocator);
}

test "logins can be handled on their own, and grouping can be turned off" {
    var ring = try BroadcastBuffer(SSHEvent).init(std.testing.allocator, 64);
    defer ring.deinit();
    const all = [_]EventType{ .auth_failure, .auth_failure, .auth_success, .auth_failure };
    const cases = .{
        .{ Alerts.Which.all, true, &[_]EventType{ .auth_failure, .auth_success } },
        .{ Alerts.Which.logins, true, &[_]EventType{.auth_success} },
        .{ Alerts.Which.all_but_logins, true, &[_]EventType{.auth_failure} },
        .{ Alerts.Which.all, false, &all },
    };
    inline for (cases) |case| {
        const config = Config{ .group_auth_failures = case[1] };
        const got = try testAlerts(&ring, &config, case[0], &all);
        defer std.testing.allocator.free(got);
        try std.testing.expectEqualSlices(EventType, case[2], got);
    }
}

test "a login popup is shown right after another popup" {
    const config = Config{};
    var cooldown = PopupCooldown{};
    try std.testing.expect(cooldown.allows(&config, &testEvent(.connection, 7, ""), 0));
    cooldown.shown(1);
    try std.testing.expect(!cooldown.allows(&config, &testEvent(.disconnect, 7, ""), 2));
    try std.testing.expect(cooldown.allows(&config, &testEvent(.auth_failure, 7, "root"), 2));
    try std.testing.expect(cooldown.allows(&config, &testEvent(.auth_success, 7, "root"), 2));

    const ungrouped = Config{ .group_auth_failures = false };
    try std.testing.expect(!cooldown.allows(&ungrouped, &testEvent(.auth_failure, 7, "root"), 2));
}

test "slow attempts are grouped as well" {
    var groups = FailureGroups{};
    var alerts: usize = 0;
    var t: u64 = 0;
    while (t < 24 * 60 * 60 * second) : (t += 61 * second) {
        if (groups.takeSummary(t) != null) alerts += 1;
        if (groups.admit(&testEvent(.auth_failure, 7, "root"), t)) alerts += 1;
    }
    try std.testing.expect(alerts <= 32);
}

test "logins overtake everything else and survive a flood" {
    var ring = try BroadcastBuffer(SSHEvent).init(std.testing.allocator, 4096);
    defer ring.deinit();
    var stop = std.atomic.Value(bool).init(false);
    const config = Config{ .notify_on_connection = true };
    var ctx = sink.SinkContext{ .consumer = ring.consumer(), .config = &config, .should_stop = &stop };
    var queue = AlertQueue{ .source = .{ .sink_ctx = &ctx } };

    for (0..1000) |_| ring.push(testEvent(.connection, 7, ""));
    ring.push(testEvent(.auth_failure, 8, "root"));
    ring.push(testEvent(.auth_failure, 8, "root"));
    ring.push(testEvent(.auth_success, 9, "alice"));
    queue.collectRest(0);
    try std.testing.expectEqual(EventType.auth_success, queue.pop().?.event_type);

    var failures: usize = 0;
    while (queue.pop()) |ev| {
        if (ev.event_type == .auth_failure) failures += 1;
    }
    try std.testing.expectEqual(2, failures); // the first one and the summary
}
