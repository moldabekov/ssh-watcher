const Context = @import("../backend.zig").Context;
const patterns = @import("../patterns.zig");
const follow = @import("../follow.zig");
const LogEvents = @import("../log_events.zig").LogEvents;

// Absolute paths avoid PATH-planting attacks: a writable early-PATH entry
// could otherwise replace `log`. /usr/bin/log is shipped with every macOS.
const argv = [_][]const u8{
    "/usr/bin/log", "stream", "--process", "sshd", "--style", "compact", "--level", "info",
};

pub fn run(ctx: *Context) !void {
    var reader = Reader{ .events = .{ .ctx = ctx, .backend = .logstream } };
    return follow.run("logstream", ctx, &reader);
}

const Reader = struct {
    events: LogEvents,

    pub fn command(_: *Reader) []const []const u8 {
        return &argv;
    }

    pub fn line(self: *Reader, text: []const u8) void {
        // "<date> <time> <type> sshd[<pid>:<tid>] (<library>) [<subsystem>] <message>"
        self.events.handle(patterns.parseLine(text), null);
    }
};
