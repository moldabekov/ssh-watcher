const std = @import("std");
const Context = @import("../backend.zig").Context;
const patterns = @import("../patterns.zig");
const LogEvents = @import("../log_events.zig").LogEvents;

const c = @cImport({
    @cInclude("systemd/sd-journal.h");
});

pub fn run(ctx: *Context) !void {
    var events = LogEvents{ .ctx = ctx, .backend = .journal };
    var journal: ?*c.sd_journal = null;
    if (c.sd_journal_open(&journal, c.SD_JOURNAL_LOCAL_ONLY) < 0)
        return error.Unexpected;
    defer c.sd_journal_close(journal);

    // Match the process, not the unit: disconnect messages come from per-session
    // scopes (session-N.scope). sshd-session exists since OpenSSH 9.8; before,
    // sshd itself logs everything. Matches on the same field are alternatives.
    inline for (.{ "_COMM=sshd-session", "_COMM=sshd" }) |match| {
        if (c.sd_journal_add_match(journal, match, match.len) < 0)
            return error.Unexpected;
    }

    // Seek to tail — only process new messages
    if (c.sd_journal_seek_tail(journal) < 0)
        return error.Unexpected;
    _ = c.sd_journal_previous(journal);

    while (!ctx.stopped()) {
        const wait_rc = c.sd_journal_wait(journal, 1000 * 1000);
        if (wait_rc < 0) return error.JournalUnavailable;
        if (wait_rc == c.SD_JOURNAL_NOP) continue;

        while (c.sd_journal_next(journal) > 0) {
            var msg_data: [*c]const u8 = undefined;
            var msg_len: usize = 0;
            if (c.sd_journal_get_data(journal, "MESSAGE", @ptrCast(&msg_data), &msg_len) < 0) continue;

            // Extract PID from _PID journal field
            var pid_data: [*c]const u8 = undefined;
            var pid_len: usize = 0;
            var pid: u32 = 0;
            if (c.sd_journal_get_data(journal, "_PID", @ptrCast(&pid_data), &pid_len) >= 0) {
                const pid_full = pid_data[0..pid_len];
                if (std.mem.indexOf(u8, pid_full, "=")) |eq| {
                    pid = std.fmt.parseInt(u32, pid_full[eq + 1 ..], 10) catch 0;
                }
            }

            // MESSAGE=<actual message>
            const msg_full = msg_data[0..msg_len];
            if (std.mem.indexOf(u8, msg_full, "=")) |eq_pos| {
                events.handle(patterns.parseMessage(msg_full[eq_pos + 1 ..]), if (pid != 0) pid else null);
            }
        }
    }
}
