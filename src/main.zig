const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;

const is_linux = builtin.os.tag == .linux;
const is_macos = builtin.os.tag == .macos;
const linux = if (is_linux) std.os.linux else void;

comptime {
    if (!is_linux and !is_macos) @compileError("ssh-watcher currently supports only Linux and macOS targets");
}

pub const event = @import("event.zig");
const ring_buffer = @import("ring_buffer.zig");
const BroadcastBuffer = ring_buffer.BroadcastBuffer;
const SSHEvent = event.SSHEvent;
const config_mod = @import("config.zig");
const Config = config_mod.Config;
const session_mod = @import("session.zig");
const backend_mod = @import("detect/backend.zig");
const Supervisor = @import("detect/supervisor.zig").Supervisor;
const logwriter = @import("notify/logwriter.zig");
const desktop = if (is_linux) @import("notify/linux/desktop.zig") else if (is_macos) @import("notify/macos/desktop.zig") else void;
const webhook = @import("notify/webhook.zig");
const alerts = @import("notify/alerts.zig");
const sink_mod = @import("notify/sink.zig");

const VERSION = "0.6.4";
const SYSTEM_CONFIG = "/etc/ssh-watcher/config.toml";

var should_stop = std.atomic.Value(bool).init(false);
var should_reload = std.atomic.Value(bool).init(false);
var should_dump = std.atomic.Value(bool).init(false);

fn handleSignal(sig: i32) callconv(.c) void {
    switch (sig) {
        posix.SIG.TERM, posix.SIG.INT => should_stop.store(true, .release),
        posix.SIG.HUP => should_reload.store(true, .release),
        posix.SIG.USR1 => should_dump.store(true, .release),
        else => {},
    }
}

fn setupSignals() void {
    const sa = posix.Sigaction{
        .handler = .{ .handler = &handleSignal },
        .mask = std.mem.zeroes(posix.sigset_t),
        .flags = if (is_linux) linux.SA.RESTART else 0,
    };
    posix.sigaction(posix.SIG.TERM, &sa, null);
    posix.sigaction(posix.SIG.INT, &sa, null);
    posix.sigaction(posix.SIG.HUP, &sa, null);
    posix.sigaction(posix.SIG.USR1, &sa, null);
}

pub fn main() !void {
    // Internal: webhooks are delivered by a helper process, see webhook.zig
    if (std.os.argv.len == 2 and std.mem.eql(u8, std.mem.span(std.os.argv[1]), webhook.HELPER_ARG)) {
        std.process.exit(webhook.helperMain());
    }

    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    std.debug.print("ssh-watcher v{s} starting\n", .{VERSION});

    var config = loadConfig(allocator) catch |err| {
        std.debug.print("config error: {}\n", .{err});
        return err;
    };
    defer config.deinit();

    std.debug.print("config: backend={s} desktop={} log={} webhook={}\n", .{
        @tagName(config.backend), config.desktop_enabled, config.log_enabled, config.webhook_enabled,
    });

    setupSignals();

    var ring = try BroadcastBuffer(SSHEvent).init(allocator, 1024);
    defer ring.deinit();

    const backend_type = backend_mod.select(&config, .initEmpty()) orelse {
        std.debug.print("error: no detection backend available\n", .{});
        return error.Unexpected;
    };
    std.debug.print("backend: {s}\n", .{@tagName(backend_type)});

    var detect_ctx = backend_mod.Context{
        .ring = &ring,
        .config = &config,
        .should_stop = &should_stop,
    };
    var supervisor = Supervisor{ .ctx = &detect_ctx, .active = .init(backend_type) };
    const detect_thread = try std.Thread.spawn(.{}, Supervisor.run, .{&supervisor});

    // Start sink threads
    var log_ctx: ?sink_mod.SinkContext = null;
    var log_thread: ?std.Thread = null;
    if (config.log_enabled) {
        log_ctx = .{ .consumer = ring.consumer(), .config = &config, .should_stop = &should_stop };
        log_thread = try std.Thread.spawn(.{}, logwriter.run, .{&log_ctx.?});
        std.debug.print("log sink: {s}\n", .{config.log_path});
    }

    var desktop_ctx: ?sink_mod.SinkContext = null;
    var desktop_thread: ?std.Thread = null;
    if (config.desktop_enabled) {
        desktop_ctx = .{ .consumer = ring.consumer(), .config = &config, .should_stop = &should_stop };
        desktop_thread = try std.Thread.spawn(.{}, desktop.run, .{&desktop_ctx.?});
        std.debug.print("desktop sink: enabled\n", .{});
    }

    const endpoints: []const config_mod.WebhookEndpoint = if (config.webhook_enabled) config.endpoints else &.{};
    const webhooks = try allocator.alloc(Webhook, endpoints.len);
    defer allocator.free(webhooks);
    for (webhooks, endpoints) |*hook, endpoint| try hook.start(&ring, &config, endpoint);
    if (endpoints.len > 0) {
        std.debug.print("webhook sink: {d} endpoints\n", .{config.endpoints.len});
    }

    // Session correlation table for auth_failure inference
    var sessions = session_mod.SessionTable.init(allocator, 4096);
    defer sessions.deinit();
    var timeout_ns: u64 = @as(u64, config.auth_timeout_seconds) * std.time.ns_per_s;

    // Main loop consumer — feeds session table from ring buffer events
    var session_consumer = ring.consumer();

    std.debug.print("ssh-watcher running\n", .{});
    sdNotify("READY=1\n");

    // Main loop
    while (!should_stop.load(.acquire)) {
        // Config live-reload on SIGHUP — only reload scalar values,
        // string pointers in sinks are NOT updated (they still point to old config)
        if (should_reload.load(.acquire)) {
            should_reload.store(false, .release);
            if (loadConfig(allocator)) |new_cfg| {
                // Only update scalar config values that don't involve string pointers
                // held by other threads. Full reload would require thread synchronization.
                config.auth_timeout_seconds = new_cfg.auth_timeout_seconds;
                config.notify_on_connection = new_cfg.notify_on_connection;
                config.notify_on_auth_success = new_cfg.notify_on_auth_success;
                config.notify_on_auth_failure = new_cfg.notify_on_auth_failure;
                config.notify_on_disconnect = new_cfg.notify_on_disconnect;
                config.group_auth_failures = new_cfg.group_auth_failures;
                timeout_ns = @as(u64, new_cfg.auth_timeout_seconds) * std.time.ns_per_s;
                // Free the new config's owned buffers (we didn't take its strings)
                var tmp = new_cfg;
                tmp.deinit();
                std.debug.print("config reloaded (scalar values)\n", .{});
            } else |err| {
                std.debug.print("config reload failed: {}, keeping current\n", .{err});
            }
        }

        // Session timeout inference — only for logfile/journal/utmp/logstream/utmpx backends.
        // eBPF and OpenBSM detect auth events directly and don't need inference.
        const active = supervisor.active.load(.acquire);
        if (active != .ebpf and active != .audit_bsm) {
            while (session_consumer.pop()) |ev| {
                sessions.update(&ev);
            }
            const now: u64 = @intCast(@max(@as(i128, 0), std.time.nanoTimestamp()));
            var timeout_events: [32]SSHEvent = undefined;
            const n = sessions.checkTimeouts(now, timeout_ns, &timeout_events);
            for (timeout_events[0..n]) |ev| ring.push(ev);
        }

        // SIGUSR1 status dump
        if (should_dump.load(.acquire)) {
            should_dump.store(false, .release);
            std.debug.print("=== ssh-watcher status ===\n", .{});
            std.debug.print("backend: {s}\n", .{@tagName(active)});
            std.debug.print("ring buffer write pos: {d} (capacity: {d})\n", .{
                ring.write_pos.load(.monotonic), ring.capacity,
            });
            std.debug.print("active sessions: {d}\n", .{sessions.entries.count()});
            // Per-consumer drop counters. Reads are best-effort (sink
            // threads update their own cursors) — sufficient for an
            // operator status dump. A consumer that is dropping events
            // indicates its thread is slower than the event producer.
            std.debug.print("drops (session): {d}\n", .{session_consumer.dropped});
            if (log_ctx) |*lc| std.debug.print("drops (log):     {d}\n", .{lc.consumer.dropped});
            if (desktop_ctx) |*dc| std.debug.print("drops (desktop): {d}\n", .{dc.consumer.dropped});
            for (webhooks, 1..) |*hook, i| std.debug.print("drops (webhook {d}): {d}, logins: {d}\n", .{
                i, hook.contexts[0].consumer.dropped, hook.contexts[1].consumer.dropped,
            });
            std.debug.print("parser misses:   {d}\n", .{detect_ctx.parse_misses.load(.monotonic)});
            std.debug.print("===========================\n", .{});
        }

        std.Thread.sleep(500 * std.time.ns_per_ms);
    }

    // Graceful shutdown
    sdNotify("STOPPING=1\n");
    std.debug.print("shutting down\n", .{});
    detect_thread.join();
    for (webhooks) |*hook| for (hook.threads) |thread| thread.join();
    if (desktop_thread) |t| t.join();
    if (log_thread) |t| t.join();
    std.debug.print("ssh-watcher stopped\n", .{});
    // Exit with an error so that the service manager notices and restarts us
    if (supervisor.gave_up.load(.acquire)) return error.NoWorkingBackend;
}

/// The two senders of a webhook endpoint. Must not move once started.
const Webhook = struct {
    contexts: [2]sink_mod.SinkContext,
    senders: [2]webhook.Sender,
    threads: [2]std.Thread,
    login_refused: std.atomic.Value(bool),

    fn start(self: *Webhook, ring: *BroadcastBuffer(SSHEvent), config: *const Config, endpoint: config_mod.WebhookEndpoint) !void {
        self.login_refused = .init(false);
        for (&self.contexts, &self.senders, &self.threads, [_]alerts.Alerts.Which{ .all_but_logins, .logins }) |*ctx, *sender, *thread, which| {
            ctx.* = .{ .consumer = ring.consumer(), .config = config, .should_stop = &should_stop };
            sender.* = .{
                .queue = .{ .source = .{ .sink_ctx = ctx, .which = which } },
                .endpoint = endpoint,
                .login_refused = &self.login_refused,
            };
            thread.* = try std.Thread.spawn(.{}, webhook.Sender.run, .{sender});
        }
    }
};

/// Comptime-selected sdNotify: real impl on Linux, no-op on other platforms.
/// Avoids referencing `linux.*` types on macOS where `linux` is `void`.
const sdNotify = if (is_linux) sdNotifyImpl else struct {
    fn f(_: []const u8) void {}
}.f;

/// Send sd_notify state to systemd via raw Unix datagram socket.
/// No libsystemd dependency — just a socket write to $NOTIFY_SOCKET.
/// Defense-in-depth: this function references linux.* types (AF.UNIX,
/// SOCK.DGRAM, sockaddr.un) which resolve to `void` members on macOS.
/// The comptime-selected wrapper above (`sdNotify`) is what prevents
/// the analyzer from looking inside this body on non-Linux targets;
/// this assertion makes the intent explicit.
fn sdNotifyImpl(state: []const u8) void {
    comptime {
        if (!is_linux) @compileError("sdNotifyImpl must only be compiled for linux");
    }
    const addr_str = std.posix.getenv("NOTIFY_SOCKET") orelse return;
    if (addr_str.len == 0) return;

    const sock = posix.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0) catch return;
    defer posix.close(sock);

    var sa: linux.sockaddr.un = .{ .path = undefined };
    @memset(&sa.path, 0);
    if (addr_str[0] == '@') {
        // Abstract socket: first byte is NUL
        sa.path[0] = 0;
        const copy_len = @min(addr_str.len - 1, sa.path.len - 1);
        @memcpy(sa.path[1 .. 1 + copy_len], addr_str[1 .. 1 + copy_len]);
    } else {
        const copy_len = @min(addr_str.len, sa.path.len);
        @memcpy(sa.path[0..copy_len], addr_str[0..copy_len]);
    }

    _ = posix.sendto(sock, state, 0, @ptrCast(&sa), @sizeOf(@TypeOf(sa))) catch {};
}

fn loadConfig(allocator: std.mem.Allocator) !Config {
    var sys_config: ?Config = null;
    var sys_content: ?[]const u8 = null;
    if (config_mod.loadFile(allocator, SYSTEM_CONFIG)) |content| {
        sys_config = try config_mod.parse(allocator, content);
        sys_content = content;
    } else |_| {}

    const home = std.posix.getenv("HOME") orelse {
        if (sys_config) |*sc| sc.ownContent(sys_content.?);
        return sys_config orelse Config{};
    };
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const user_path = std.fmt.bufPrint(&path_buf, "{s}/.config/ssh-watcher/config.toml", .{home}) catch {
        if (sys_config) |*sc| sc.ownContent(sys_content.?);
        return sys_config orelse Config{};
    };

    if (config_mod.loadFile(allocator, user_path)) |user_content| {
        const user_config = try config_mod.parse(allocator, user_content);
        if (sys_config) |sys| {
            var merged = config_mod.mergeConfigs(sys, user_config);
            merged.allocator = allocator;
            merged.ownContent(sys_content.?);
            merged.ownContent(user_content);
            if (user_config.endpoints.len > 0 and sys.endpoints.len > 0) {
                allocator.free(sys.endpoints);
            }
            return merged;
        }
        var uc = user_config;
        uc.ownContent(user_content);
        return uc;
    } else |_| {}

    if (sys_config) |*sc| {
        sc.ownContent(sys_content.?);
    }
    return sys_config orelse Config{};
}

test {
    _ = event;
    _ = @import("ring_buffer.zig");
    _ = @import("config.zig");
    _ = @import("template.zig");
    _ = @import("detect/patterns.zig");
    _ = @import("detect/backend.zig");
    _ = @import("detect/supervisor.zig");
    _ = @import("detect/log_events.zig");
    _ = @import("detect/follow.zig");
    _ = @import("detect/logins.zig");
    _ = @import("detect/ip.zig");
    _ = @import("session.zig");
    _ = @import("notify/sink.zig");
    _ = @import("notify/logwriter.zig");
    _ = @import("notify/webhook.zig");
    _ = @import("notify/alerts.zig");
    _ = @import("json.zig");
    _ = @import("child.zig");
    if (is_linux) {
        _ = @import("detect/linux/logfile.zig");
        _ = @import("detect/linux/journal.zig");
        _ = @import("detect/linux/ebpf.zig");
        _ = @import("detect/linux/auth_log.zig");
        _ = @import("detect/linux/utmp.zig");
        _ = @import("notify/linux/dbus.zig");
        _ = @import("notify/linux/desktop.zig");
    }
    if (is_macos) {
        _ = @import("detect/macos/logstream.zig");
        _ = @import("detect/macos/utmpx.zig");
        _ = @import("detect/macos/audit_bsm.zig");
        _ = @import("notify/macos/desktop.zig");
    }
}
