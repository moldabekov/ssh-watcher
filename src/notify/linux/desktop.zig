const std = @import("std");
const SSHEvent = @import("../../event.zig").SSHEvent;
const EventType = @import("../../event.zig").EventType;
const Config = @import("../../config.zig").Config;
const Urgency = @import("../../config.zig").Urgency;
const dbus = @import("dbus.zig");
const template = @import("../../template.zig");
const sink = @import("../sink.zig");
const alerts = @import("../alerts.zig");
const clock = @import("../../clock.zig");
const child_process = @import("../../child.zig");

const c = @cImport({ @cInclude("pwd.h"); @cInclude("unistd.h"); });

const SEND_TIMEOUT_NS: u64 = 5 * std.time.ns_per_s;
/// The process that talks to a desktop ends itself by then. It runs as that
/// user, and as a service we may not stop other users' processes.
const SENDER_LIFETIME_S = 4;

/// Users whose desktop hung recently. Without this, one user could delay the
/// alerts of all others again and again. Only used by the desktop thread.
const Unresponsive = struct {
    const PAUSE_NS = 60 * std.time.ns_per_s;
    const Entry = struct { uid: std.posix.uid_t, until: u64 };
    entries: [32]Entry = @splat(.{ .uid = 0, .until = 0 }),
    next: usize = 0,

    fn add(self: *Unresponsive, uid: std.posix.uid_t, now: u64) void {
        self.entries[self.next % self.entries.len] = .{ .uid = uid, .until = now + PAUSE_NS };
        self.next +%= 1;
    }

    fn contains(self: *const Unresponsive, uid: std.posix.uid_t, now: u64) bool {
        for (self.entries) |entry| if (entry.uid == uid and now < entry.until) return true;
        return false;
    }
};
var unresponsive: Unresponsive = .{};

const Delivery = enum { sent, failed, hung };
/// Normally this takes milliseconds.
const SLOW_NS = std.time.ns_per_s;

pub fn run(ctx: *sink.SinkContext) void {
    // Probe once at startup — if no notification path works, disable silently
    if (!probeNotifications()) {
        std.log.warn("desktop: no notification daemon found, disabling desktop sink", .{});
        return;
    }

    var queue = alerts.AlertQueue{ .source = .{ .sink_ctx = ctx } };
    var cooldown = alerts.PopupCooldown{};

    while (!ctx.stopped()) {
        queue.collect(clock.monotonic());
        if (queue.pop()) |ev| {
            if (!cooldown.allows(ctx.config, &ev, clock.monotonic())) continue;
            sendNotification(ctx.config, &ev, &queue);
            cooldown.shown(clock.monotonic());
        } else {
            std.Thread.sleep(50 * std.time.ns_per_ms);
        }
    }
    queue.collectRest(clock.monotonic());
    while (queue.popForShutdown()) |ev| sendNotification(ctx.config, &ev, &queue);
}

/// Check if any user has a D-Bus session bus socket.
/// We don't try authenticating (dbus-broker may reject cross-UID auth),
/// just verify the socket file exists — notify-send fallback with UID
/// switch can still deliver even if our D-Bus direct path fails.
fn probeNotifications() bool {
    var dir = std.fs.openDirAbsolute("/run/user", .{ .iterate = true }) catch return false;
    defer dir.close();
    var iter = dir.iterate();
    while (iter.next() catch null) |entry| {
        if (entry.kind != .directory) continue;
        _ = std.fmt.parseInt(std.posix.uid_t, entry.name, 10) catch continue;
        var path_buf: [256]u8 = undefined;
        const bus_path = std.fmt.bufPrint(&path_buf, "/run/user/{s}/bus", .{entry.name}) catch continue;
        std.fs.accessAbsolute(bus_path, .{}) catch continue;
        return true;
    }
    return false;
}

fn sendNotification(config: *const Config, ev: *const SSHEvent, queue: *alerts.AlertQueue) void {
    var title_buf: [256]u8 = undefined;
    var body_buf: [512]u8 = undefined;
    const title = template.expand(config.title_template, ev, &title_buf) catch "SSH Event";
    const body = (if (ev.repeated) |repeated|
        template.summaryText(ev, repeated, &body_buf)
    else
        template.expand(config.body_template, ev, &body_buf)) catch "unknown";
    const urgency = urgencyByte(config, ev.event_type);
    sendToSessions(title, body, urgency, queue);
}

/// `queue` keeps collecting while a desktop is slow to respond.
fn sendToSessions(title: []const u8, body: []const u8, urgency: u8, queue: *alerts.AlertQueue) void {
    const our_uid = std.os.linux.getuid();
    var dir = std.fs.openDirAbsolute("/run/user", .{ .iterate = true }) catch return;
    defer dir.close();
    var iter = dir.iterate();

    // Notify ALL active desktop sessions, not just the first.
    // Local users should see SSH events regardless of who connected.
    while (iter.next() catch null) |entry| {
        if (entry.kind != .directory) continue;
        const uid = std.fmt.parseInt(std.posix.uid_t, entry.name, 10) catch continue;
        var addr_buf: [256]u8 = undefined;
        const addr = std.fmt.bufPrint(&addr_buf, "unix:path=/run/user/{s}/bus", .{entry.name}) catch continue;

        if (our_uid == uid) {
            if (sendViaDbus(addr, title, body, urgency)) {
                std.log.debug("desktop: sent via dbus-direct (uid={d})\n", .{uid});
                continue;
            }
        } else {
            if (unresponsive.contains(uid, clock.monotonic())) continue;
            const start = clock.monotonic();
            var delivery = sendViaDbusFork(addr, uid, title, body, urgency, queue);
            if (delivery == .failed) {
                std.log.debug("desktop: fork failed, falling back to notify-send (uid={d})\n", .{uid});
                delivery = notifySendFallback(title, body, urgency, uid, entry.name, queue);
            }
            // Judge by the time it took, not by the result: a desktop could
            // answer just before the limit every time
            if (delivery == .hung or clock.monotonic() - start > SLOW_NS) {
                std.log.warn("desktop: the session of uid {d} is slow or does not respond, skipping it for a minute", .{uid});
                unresponsive.add(uid, clock.monotonic());
            }
        }
    }
}

/// D-Bus direct — works when process UID matches the bus owner.
fn sendViaDbus(addr: []const u8, title: []const u8, body: []const u8, urgency: u8) bool {
    var conn = dbus.Connection.connect(addr) catch return false;
    defer conn.close();
    conn.notify(title, body, urgency) catch return false;
    return true;
}

/// Fork a child, drop to target UID, send via D-Bus as that user.
/// Safe after fork: dbus.Connection uses only stack buffers and syscalls.
fn sendViaDbusFork(addr: []const u8, target_uid: std.posix.uid_t, title: []const u8, body: []const u8, urgency: u8, queue: *alerts.AlertQueue) Delivery {
    // Resolve target user's actual GID before forking
    const pw = c.getpwuid(target_uid);
    const target_gid: std.posix.uid_t = if (pw != null) pw.*.pw_gid else target_uid;

    const pid = std.posix.fork() catch return .failed;
    if (pid == 0) {
        // Child — drop ALL privileges, send notification, exit.
        // 1. Clear supplementary groups (inherited from root)
        // 2. Set primary GID to target user's actual GID
        // 3. Set UID to target user
        const SYS = std.os.linux.SYS;
        if (@as(isize, @bitCast(std.os.linux.syscall2(SYS.setgroups, 0, 0))) < 0) std.posix.exit(1);
        if (@as(isize, @bitCast(std.os.linux.setgid(target_gid))) < 0) std.posix.exit(1);
        if (@as(isize, @bitCast(std.os.linux.setuid(target_uid))) < 0) std.posix.exit(1);
        _ = c.alarm(SENDER_LIFETIME_S);
        var conn = dbus.Connection.connect(addr) catch std.posix.exit(1);
        conn.notify(title, body, urgency) catch {
            conn.close();
            std.posix.exit(1);
        };
        conn.close();
        std.posix.exit(0);
    }
    // Parent
    const code = child_process.waitPid(pid, SEND_TIMEOUT_NS, queue) orelse return .hung;
    return if (code == 0) .sent else .failed;
}

fn notifySendFallback(title: []const u8, body: []const u8, urgency: u8, target_uid: std.posix.uid_t, uid_name: []const u8, queue: *alerts.AlertQueue) Delivery {
    const u_str: []const u8 = if (urgency == 0) "low" else if (urgency == 2) "critical" else "normal";

    // Use `env` to inject DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR
    // so notify-send can find the target user's session bus
    var bus_env: [256]u8 = undefined;
    const bus_arg = std.fmt.bufPrint(&bus_env, "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{s}/bus", .{uid_name}) catch return .failed;
    var xdg_env: [128]u8 = undefined;
    const xdg_arg = std.fmt.bufPrint(&xdg_env, "XDG_RUNTIME_DIR=/run/user/{s}", .{uid_name}) catch return .failed;

    var child = std.process.Child.init(
        // `timeout` because as a service we may not stop another user's process
        &.{ "env", bus_arg, xdg_arg, "timeout", "-k", "1", "3", "notify-send", "-a", "ssh-watcher", "-u", u_str, title, body },
        std.heap.page_allocator,
    );
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Ignore;
    child.stderr_behavior = .Ignore;
    child.uid = target_uid;
    const fallback_pw = c.getpwuid(target_uid);
    child.gid = if (fallback_pw != null) fallback_pw.*.pw_gid else target_uid;

    child.spawn() catch return .failed;
    const code = child_process.waitWithTimeout(&child, SEND_TIMEOUT_NS, queue) orelse return .hung;
    return switch (code) {
        0 => .sent,
        124, 137 => .hung, // stopped by `timeout`
        else => .failed,
    };
}

fn urgencyByte(config: *const Config, et: EventType) u8 {
    const u = switch (et) {
        .connection => config.urgency_connection,
        .auth_success => config.urgency_success,
        .auth_failure => config.urgency_failure,
        .disconnect => config.urgency_disconnect,
    };
    return switch (u) {
        .low => 0,
        .normal => 1,
        .critical => 2,
    };
}

test "urgencyByte" {
    const config = Config{};
    try std.testing.expectEqual(@as(u8, 1), urgencyByte(&config, .auth_success));
    try std.testing.expectEqual(@as(u8, 2), urgencyByte(&config, .auth_failure));
    try std.testing.expectEqual(@as(u8, 0), urgencyByte(&config, .connection));
    try std.testing.expectEqual(@as(u8, 0), urgencyByte(&config, .disconnect));
}

test "a desktop that hung is skipped for a while" {
    var users = Unresponsive{};
    try std.testing.expect(!users.contains(0, 0));
    users.add(1500, 10);
    try std.testing.expect(users.contains(1500, 11));
    try std.testing.expect(!users.contains(1501, 11));
    try std.testing.expect(!users.contains(1500, 11 + Unresponsive.PAUSE_NS));
}
