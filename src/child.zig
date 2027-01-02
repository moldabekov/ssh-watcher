const std = @import("std");
const posix = std.posix;
const clock = @import("clock.zig");

const POLL_NS: u64 = 20 * std.time.ns_per_ms;
const KILL_WAIT_NS: u64 = std.time.ns_per_s;

/// Wait for a spawned child process, but kill it after `timeout_ns`. Returns
/// its exit code, or null if it did not start, was killed or crashed. `idle`
/// runs while waiting. Replaces child.wait(), which has no time limit.
pub fn waitWithTimeout(child: *std.process.Child, timeout_ns: u64, idle: anytype) ?u8 {
    // Also closes the pipe on which spawn() reports errors. If that is one,
    // the process is a failed copy of ours that still has to be reaped.
    child.waitForSpawn() catch {};
    return waitPid(child.id, timeout_ns, idle);
}

/// Same for a plain fork().
pub fn waitPid(pid: posix.pid_t, timeout_ns: u64, idle: anytype) ?u8 {
    if (poll(pid, timeout_ns, idle)) |status| return exitCode(status);
    posix.kill(pid, posix.SIG.KILL) catch |err| {
        // As a service we may not signal processes of other users. Waiting for
        // such a process could take forever, so leave it behind.
        std.log.warn("cannot stop process {d}: {}", .{ pid, err });
    };
    _ = poll(pid, KILL_WAIT_NS, idle);
    return null;
}

/// The exit status, or null if the process is still running after `timeout_ns`.
fn poll(pid: posix.pid_t, timeout_ns: u64, idle: anytype) ?u32 {
    const deadline = clock.monotonic() +| timeout_ns;
    while (true) {
        const res = posix.waitpid(pid, posix.W.NOHANG);
        if (res.pid != 0) return res.status;
        if (clock.monotonic() >= deadline) return null;
        idle.idle();
        std.Thread.sleep(POLL_NS);
    }
}

fn exitCode(status: u32) ?u8 {
    return if (posix.W.IFEXITED(status)) posix.W.EXITSTATUS(status) else null;
}

pub const NoIdle = struct {
    pub fn idle(_: NoIdle) void {}
};

fn spawnSleep(seconds: []const u8) !std.process.Child {
    var child = std.process.Child.init(&.{ "sleep", seconds }, std.testing.allocator);
    try child.spawn();
    return child;
}

test "a child that hangs is killed" {
    var child = try spawnSleep("30");
    var timer = try std.time.Timer.start();
    try std.testing.expectEqual(null, waitWithTimeout(&child, 100 * std.time.ns_per_ms, NoIdle{}));
    try std.testing.expect(timer.read() < 5 * std.time.ns_per_s);
    try std.testing.expectError(error.ProcessNotFound, posix.kill(child.id, 0));
}

test "the exit code of a finished child is returned" {
    var child = try spawnSleep("0");
    try std.testing.expectEqual(0, waitWithTimeout(&child, 10 * std.time.ns_per_s, NoIdle{}).?);
}

/// For tests that look for leaks.
pub fn openFiles() usize {
    var count: usize = 0;
    for (0..256) |fd| {
        // Not posix.fcntl: it treats a closed descriptor as a bug
        if (std.c.fcntl(@intCast(fd), posix.F.GETFD) != -1) count += 1;
    }
    return count;
}

test "children leave no open files behind" {
    const before = openFiles();
    for (0..5) |_| {
        var child = try spawnSleep("0");
        _ = waitWithTimeout(&child, 10 * std.time.ns_per_s, NoIdle{});
    }
    try std.testing.expectEqual(before, openFiles());
}
