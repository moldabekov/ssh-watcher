const std = @import("std");
const backend = @import("../backend.zig");
const Context = backend.Context;
const Logins = @import("../logins.zig").Logins;

/// Login results for the eBPF backend, read from sshd's log in a second thread.
/// The probe sees connections and processes, but only sshd knows that a
/// password or key was rejected and which user name was tried. It also reports
/// logins that start no program (ssh -N), which the probe cannot see.
pub const AuthLog = struct {
    ctx: Context,
    logins: Logins,
    should_stop: std.atomic.Value(bool),
    thread: ?std.Thread,

    /// `self` must stay in place until stop() returns.
    pub fn start(self: *AuthLog, main: *Context) void {
        self.logins = .{};
        main.logins = &self.logins;
        self.should_stop = .init(false);
        self.ctx = .{
            .ring = main.ring,
            .config = main.config,
            .should_stop = &self.should_stop,
            .only = .initMany(&.{ .auth_success, .auth_failure }),
            .logins = &self.logins,
            .parent = main,
        };
        self.thread = std.Thread.spawn(.{}, run, .{&self.ctx}) catch |err| blk: {
            std.log.err("failed logins will not be reported: {}", .{err});
            break :blk null;
        };
    }

    pub fn stop(self: *AuthLog, main: *Context) void {
        self.should_stop.store(true, .release);
        if (self.thread) |thread| thread.join();
        main.logins = null;
    }

    fn run(ctx: *Context) void {
        for ([_]backend.BackendType{ .journal, .logfile }) |source| {
            if (!backend.available(source)) continue;
            std.log.info("ebpf: reading login results from the {s}", .{@tagName(source)});
            const result = switch (source) {
                .journal => @import("journal.zig").run(ctx),
                .logfile => @import("logfile.zig").run(ctx),
                else => unreachable,
            };
            if (result) |_| return else |err| {
                std.log.err("reading login results from the {s} failed: {}", .{ @tagName(source), err });
            }
        }
        std.log.warn("no usable sshd log found, failed logins will not be reported", .{});
    }
};
