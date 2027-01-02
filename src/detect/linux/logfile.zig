const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const Context = @import("../backend.zig").Context;
const patterns = @import("../patterns.zig");
const LogEvents = @import("../log_events.zig").LogEvents;

const log_paths = [_][]const u8{ "/var/log/auth.log", "/var/log/secure" };

pub fn run(ctx: *Context) !void {
    var events = LogEvents{ .ctx = ctx, .backend = .logfile };
    const path = for (log_paths) |p| {
        std.fs.accessAbsolute(p, .{}) catch continue;
        break p;
    } else return error.FileNotFound;

    var file = try std.fs.openFileAbsolute(path, .{});
    defer file.close();
    try file.seekFromEnd(0);

    // inotify setup — use raw u32 flags for 0.15.2 API
    const ifd = try posix.inotify_init1(linux.IN.CLOEXEC | linux.IN.NONBLOCK);
    defer posix.close(ifd);
    var watch = try posix.inotify_add_watch(ifd, path, linux.IN.MODIFY);

    var line_buf: [4096]u8 = undefined;
    var line_len: usize = 0;
    var read_buf: [4096]u8 = undefined;
    var pollfds = [_]posix.pollfd{.{ .fd = ifd, .events = linux.POLL.IN, .revents = 0 }};

    while (!ctx.stopped()) {
        const ready = posix.poll(&pollfds, 1000) catch 0;
        if (ready > 0) _ = posix.read(ifd, &read_buf) catch 0; // drain inotify events

        while (true) {
            const n = file.read(&read_buf) catch break;
            if (n == 0) {
                // Finished with this file; carry on if log rotation left a new one
                if (!replaced(file, path)) break;
                const new_file = std.fs.openFileAbsolute(path, .{}) catch break;
                file.close();
                file = new_file;
                line_len = 0;
                posix.inotify_rm_watch(ifd, watch);
                watch = try posix.inotify_add_watch(ifd, path, linux.IN.MODIFY);
                continue;
            }
            for (read_buf[0..n]) |byte| {
                if (byte == '\n') {
                    if (line_len > 0) {
                        events.handle(patterns.parseLine(line_buf[0..line_len]), null);
                        line_len = 0;
                    }
                } else if (line_len < line_buf.len) {
                    line_buf[line_len] = byte;
                    line_len += 1;
                }
            }
        }
    }
}

/// True if `path` now names another file, or the open one was truncated.
fn replaced(file: std.fs.File, path: []const u8) bool {
    const open = file.stat() catch return true;
    const named = std.fs.cwd().statFile(path) catch return false; // not created yet
    const position = file.getPos() catch return true;
    return named.inode != open.inode or open.size < position;
}

test "replaced notices rotation and truncation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    (try tmp.dir.createFile("log", .{})).close();
    const path = try tmp.dir.realpath("log", &path_buf);

    const writer = try tmp.dir.openFile("log", .{ .mode = .read_write });
    defer writer.close();
    try writer.writeAll("line\n");
    const file = try tmp.dir.openFile("log", .{});
    defer file.close();
    try file.seekFromEnd(0);
    try std.testing.expect(!replaced(file, path));

    try writer.setEndPos(0);
    try std.testing.expect(replaced(file, path));

    try tmp.dir.rename("log", "log.1");
    (try tmp.dir.createFile("log", .{})).close();
    try std.testing.expect(replaced(file, path));
}
