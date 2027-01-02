const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const Context = @import("backend.zig").Context;
const clock = @import("../clock.zig");

const MAX_CONSECUTIVE_FAILURES = 3;
const RESPAWN_DELAY_NS = 5 * std.time.ns_per_s;
const STABLE_RUN_NS = 60 * std.time.ns_per_s;
const POLL_TIMEOUT_MS = 500;
const STOP_GRACE_NS = 300 * std.time.ns_per_ms;
/// The journal as JSON needs more than the message: up to 6 bytes per
/// character, plus the other fields.
const MAX_LINE = 16 * 1024;

/// Run a command that prints a log as it grows, and pass each line to
/// `handler.line()`. Returns when the daemon stops. If the command ends it is
/// started again, but not forever. `handler.command()` is asked each time, so
/// that it can continue where the last one ended.
pub fn run(comptime name: []const u8, ctx: *Context, handler: anytype) !void {
    var failures: u8 = 0;
    while (!ctx.stopped()) {
        const start = clock.monotonic();
        const argv = handler.command();
        readLines(name, argv, ctx, handler) catch |err| {
            const ran = clock.monotonic() - start;
            // When the service is stopped, systemd ends the command as well,
            // maybe a moment before we notice. That is no error.
            std.Thread.sleep(STOP_GRACE_NS);
            if (ctx.stopped()) return;
            std.log.err("{s}: {s} ended after {d}s: {}", .{ name, argv[0], ran / std.time.ns_per_s, err });
            // It worked for a while: do not let rare hiccups add up
            failures = if (ran > STABLE_RUN_NS) 0 else failures + 1;
            if (failures >= MAX_CONSECUTIVE_FAILURES) return error.TooManyFailures;
            pause(ctx);
        };
    }
}

fn pause(ctx: *Context) void {
    const end = clock.monotonic() + RESPAWN_DELAY_NS;
    while (clock.monotonic() < end and !ctx.stopped()) std.Thread.sleep(50 * std.time.ns_per_ms);
}

fn readLines(comptime name: []const u8, argv: []const []const u8, ctx: *Context, handler: anytype) !void {
    var child = std.process.Child.init(argv, std.heap.page_allocator);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Pipe;
    // journalctl explains problems there; macOS `log` greets with a banner
    child.stderr_behavior = if (builtin.os.tag == .linux) .Inherit else .Ignore;
    try child.spawn();
    child.waitForSpawn() catch |err| {
        // Not child.wait(): it returns the same error and cleans up nothing
        if (child.stdout) |out| out.close();
        _ = posix.waitpid(child.id, 0);
        return err;
    };
    defer _ = child.kill() catch {};

    const stdout = child.stdout orelse return error.NoStdout;
    var pollfds = [_]posix.pollfd{.{ .fd = stdout.handle, .events = posix.POLL.IN, .revents = 0 }};
    var line_buf: [MAX_LINE]u8 = undefined;
    var line_len: usize = 0;
    var truncated = false;
    var read_buf: [4096]u8 = undefined;

    while (!ctx.stopped()) {
        if (try posix.poll(&pollfds, POLL_TIMEOUT_MS) == 0) continue;

        // Drain readable bytes FIRST — when the child exits after writing its
        // final buffer, both POLLIN and POLLHUP are set, and reacting to HUP
        // before reading would drop the tail of the log.
        const revents = pollfds[0].revents;
        if (revents & posix.POLL.IN != 0) {
            const n = try stdout.read(&read_buf);
            if (n == 0) return error.EndOfStream;
            for (read_buf[0..n]) |byte| {
                if (byte == '\n') {
                    if (line_len > 0 and !truncated) handler.line(line_buf[0..line_len]);
                    line_len = 0;
                    truncated = false;
                } else if (line_len < line_buf.len) {
                    line_buf[line_len] = byte;
                    line_len += 1;
                } else if (!truncated) {
                    std.log.warn("{s}: line > {d} bytes, dropping", .{ name, line_buf.len });
                    truncated = true;
                }
            }
        } else if (revents & (posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL) != 0) {
            return error.EndOfStream;
        }
    }
}

const SSHEvent = @import("../event.zig").SSHEvent;
const BroadcastBuffer = @import("../ring_buffer.zig").BroadcastBuffer;
const Config = @import("../config.zig").Config;

test "every complete line of the command is passed on" {
    const Lines = struct {
        stop: *std.atomic.Value(bool),
        seen: std.ArrayList(u8) = .empty,

        pub fn command(_: *@This()) []const []const u8 {
            return &.{ "/bin/sh", "-c", "echo one; echo; printf tw; sleep 0.1; echo o; echo last; sleep 30" };
        }

        pub fn line(self: *@This(), text: []const u8) void {
            if (std.mem.eql(u8, text, "last")) return self.stop.store(true, .release);
            self.seen.print(std.testing.allocator, "<{s}>", .{text[0..@min(text.len, 8)]}) catch unreachable;
        }
    };
    var ring = try BroadcastBuffer(SSHEvent).init(std.testing.allocator, 4);
    defer ring.deinit();
    var stop = std.atomic.Value(bool).init(false);
    const config = Config{};
    var ctx = Context{ .ring = &ring, .config = &config, .should_stop = &stop };
    var lines = Lines{ .stop = &stop };
    defer lines.seen.deinit(std.testing.allocator);

    try run("test", &ctx, &lines);
    try std.testing.expectEqualStrings("<one><two>", lines.seen.items);
}

test "a command that cannot be started leaves nothing behind" {
    const openFiles = @import("../child.zig").openFiles;
    const Nothing = struct {
        pub fn line(_: *@This(), _: []const u8) void {}
    };
    var ring = try BroadcastBuffer(SSHEvent).init(std.testing.allocator, 4);
    defer ring.deinit();
    var stop = std.atomic.Value(bool).init(false);
    const config = Config{};
    var ctx = Context{ .ring = &ring, .config = &config, .should_stop = &stop };
    var nothing = Nothing{};
    const before = openFiles();
    try std.testing.expectError(error.FileNotFound, readLines("test", &.{"/nonexistent"}, &ctx, &nothing));
    try std.testing.expectEqual(before, openFiles());
    // No child left either, running or not
    try std.testing.expectEqual(-1, std.c.waitpid(-1, null, posix.W.NOHANG));
}
