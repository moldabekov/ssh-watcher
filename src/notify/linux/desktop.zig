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

const c = @cImport({ @cInclude("pwd.h"); });

const SEND_TIMEOUT_NS: u64 = 5 * std.time.ns_per_s;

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
            if (sendViaDbusFork(addr, uid, title, body, urgency, queue)) {
                std.log.debug("desktop: sent via dbus-fork (uid={d})\n", .{uid});
                continue;
            }
            std.log.debug("desktop: fork failed, falling back to notify-send (uid={d})\n", .{uid});
            notifySendFallback(title, body, urgency, uid, entry.name, queue);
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
fn sendViaDbusFork(addr: []const u8, target_uid: std.posix.uid_t, title: []const u8, body: []const u8, urgency: u8, queue: *alerts.AlertQueue) bool {
    // Resolve target user's actual GID before forking
    const pw = c.getpwuid(target_uid);
    const target_gid: std.posix.uid_t = if (pw != null) pw.*.pw_gid else target_uid;

    const pid = std.posix.fork() catch return false;
    if (pid == 0) {
        // Child — drop ALL privileges, send notification, exit.
        // 1. Clear supplementary groups (inherited from root)
        // 2. Set primary GID to target user's actual GID
        // 3. Set UID to target user
        const SYS = std.os.linux.SYS;
        if (@as(isize, @bitCast(std.os.linux.syscall2(SYS.setgroups, 0, 0))) < 0) std.posix.exit(1);
        if (@as(isize, @bitCast(std.os.linux.setgid(target_gid))) < 0) std.posix.exit(1);
        if (@as(isize, @bitCast(std.os.linux.setuid(target_uid))) < 0) std.posix.exit(1);
        var conn = dbus.Connection.connect(addr) catch std.posix.exit(1);
        conn.notify(title, body, urgency) catch {
            conn.close();
            std.posix.exit(1);
        };
        conn.close();
        std.posix.exit(0);
    }
    // Parent
    return child_process.waitPid(pid, SEND_TIMEOUT_NS, queue) == 0;
}

fn notifySendFallback(title: []const u8, body: []const u8, urgency: u8, target_uid: std.posix.uid_t, uid_name: []const u8, queue: *alerts.AlertQueue) void {
    const u_str: []const u8 = if (urgency == 0) "low" else if (urgency == 2) "critical" else "normal";

    // Use `env` to inject DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR
    // so notify-send can find the target user's session bus
    var bus_env: [256]u8 = undefined;
    const bus_arg = std.fmt.bufPrint(&bus_env, "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{s}/bus", .{uid_name}) catch return;
    var xdg_env: [128]u8 = undefined;
    const xdg_arg = std.fmt.bufPrint(&xdg_env, "XDG_RUNTIME_DIR=/run/user/{s}", .{uid_name}) catch return;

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

    child.spawn() catch return;
    _ = child_process.waitWithTimeout(&child, SEND_TIMEOUT_NS, queue);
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
