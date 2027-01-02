const std = @import("std");
const builtin = @import("builtin");
const backend = @import("backend.zig");
const BackendType = backend.BackendType;
const Context = backend.Context;

const is_linux = builtin.os.tag == .linux;
const is_macos = builtin.os.tag == .macos;

/// Keeps a detection backend running. If one fails, the next available backend
/// takes over; when none is left the daemon is told to stop, because staying up
/// without detecting anything would look like "no logins".
pub const Supervisor = struct {
    ctx: *Context,
    active: std.atomic.Value(BackendType),
    gave_up: std.atomic.Value(bool) = .init(false),

    pub fn run(self: *Supervisor) void {
        self.runWith(startBackend);
    }

    fn runWith(self: *Supervisor, start: *const fn (BackendType, *Context) anyerror!void) void {
        var failed = backend.BackendSet.initEmpty();
        while (true) {
            const current = self.active.load(.acquire);
            if (backend.limitation(current)) |text| report("{s} backend: {s}", .{ @tagName(current), text });
            if (start(current, self.ctx)) |_| {
                if (self.ctx.stopped()) return;
                report("{s} backend stopped unexpectedly", .{@tagName(current)});
            } else |err| {
                report("{s} backend failed: {}", .{ @tagName(current), err });
                if (self.ctx.stopped()) return;
            }

            failed.insert(current);
            const next = backend.select(self.ctx.config, failed) orelse {
                report("no working detection backend left, shutting down", .{});
                self.gave_up.store(true, .release);
                self.ctx.should_stop.store(true, .release);
                return;
            };
            report("switching to the {s} backend", .{@tagName(next)});
            self.active.store(next, .release);
        }
    }
};

/// The test runner counts logged errors as failures, and here they are expected.
fn report(comptime format: []const u8, args: anytype) void {
    if (!builtin.is_test) std.log.err(format, args);
}

/// Run a backend until the daemon stops or the backend fails.
fn startBackend(kind: BackendType, ctx: *Context) anyerror!void {
    // select() never returns a foreign-OS backend, so each branch only
    // needs to dispatch its own set.
    if (is_linux) {
        return switch (kind) {
            .ebpf => {
                var auth_log: @import("linux/auth_log.zig").AuthLog = undefined;
                auth_log.start(ctx);
                defer auth_log.stop(ctx);
                return @import("linux/ebpf.zig").run(ctx);
            },
            .journal => @import("linux/journal.zig").run(ctx),
            .logfile => @import("linux/logfile.zig").run(ctx),
            .utmp => @import("linux/utmp.zig").run(ctx),
            .logstream, .audit_bsm, .utmpx_bsd => unreachable,
        };
    } else if (is_macos) {
        return switch (kind) {
            .logstream => @import("macos/logstream.zig").run(ctx),
            .audit_bsm => @import("macos/audit_bsm.zig").run(ctx),
            .utmpx_bsd => @import("macos/utmpx.zig").run(ctx),
            .ebpf, .journal, .logfile, .utmp => unreachable,
        };
    }
}

const SSHEvent = @import("../event.zig").SSHEvent;
const BroadcastBuffer = @import("../ring_buffer.zig").BroadcastBuffer;
const Config = @import("../config.zig").Config;

const FakeBackends = struct {
    var started: backend.BackendSet = .initEmpty();

    fn allFail(kind: BackendType, _: *Context) anyerror!void {
        started.insert(kind);
        return error.Broken;
    }

    fn firstFails(kind: BackendType, ctx: *Context) anyerror!void {
        const first = started.count() == 0;
        started.insert(kind);
        if (first) return error.Broken;
        ctx.should_stop.store(true, .release); // works until the daemon stops
    }
};

fn supervise(config: Config, start: *const fn (BackendType, *Context) anyerror!void) !struct { gave_up: bool, stopped: bool, tried: usize } {
    var ring = try BroadcastBuffer(SSHEvent).init(std.testing.allocator, 4);
    defer ring.deinit();
    var stop = std.atomic.Value(bool).init(false);
    var ctx = Context{ .ring = &ring, .config = &config, .should_stop = &stop };
    const first = backend.select(&config, .initEmpty()) orelse return error.SkipZigTest;
    var supervisor = Supervisor{ .ctx = &ctx, .active = .init(first) };
    FakeBackends.started = .initEmpty();
    supervisor.runWith(start);
    return .{ .gave_up = supervisor.gave_up.load(.acquire), .stopped = stop.load(.acquire), .tried = FakeBackends.started.count() };
}

test "gives up and stops the daemon when every backend fails" {
    const result = try supervise(.{}, FakeBackends.allFail);
    try std.testing.expect(result.gave_up and result.stopped);
}

test "a configured backend that fails stops the daemon" {
    const first = backend.select(&Config{}, .initEmpty()) orelse return error.SkipZigTest;
    const config = Config{ .backend = std.meta.stringToEnum(@FieldType(Config, "backend"), @tagName(first)).? };
    const result = try supervise(config, FakeBackends.allFail);
    try std.testing.expect(result.gave_up);
    try std.testing.expectEqual(1, result.tried);
}

test "another backend takes over when one fails" {
    const config = Config{};
    const first = backend.select(&config, .initEmpty()) orelse return error.SkipZigTest;
    if (backend.select(&config, .initOne(first)) == null) return error.SkipZigTest;
    const result = try supervise(config, FakeBackends.firstFails);
    try std.testing.expect(!result.gave_up);
    try std.testing.expectEqual(2, result.tried);
}
