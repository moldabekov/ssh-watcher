const std = @import("std");
const Context = @import("../backend.zig").Context;
const EventType = @import("../../event.zig").EventType;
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
    if (c.sd_journal_previous(journal) == 0) {
        // No sshd message yet (new system). From the tail, libsystemd would
        // never get to the first one; from the head it does.
        if (c.sd_journal_seek_head(journal) < 0) return error.Unexpected;
    }

    while (!ctx.stopped()) {
        const wait_rc = c.sd_journal_wait(journal, 1000 * 1000);
        if (wait_rc < 0) return error.JournalUnavailable;
        if (wait_rc == c.SD_JOURNAL_NOP) continue;

        while (c.sd_journal_next(journal) > 0) {
            // The message last: reading another field may invalidate it
            const uid = numberField(journal, "_UID");
            const pid = numberField(journal, "_PID");
            var msg_data: [*c]const u8 = undefined;
            var msg_len: usize = 0;
            if (c.sd_journal_get_data(journal, "MESSAGE", @ptrCast(&msg_data), &msg_len) < 0) continue;
            if (msg_len < "MESSAGE=".len) continue;

            const parsed = patterns.parseMessage(msg_data["MESSAGE=".len..msg_len]);
            if (parsed) |result| {
                // Anyone can name a program "sshd" and write to the journal
                if (!trusted(result.event_type, uid)) continue;
            }
            events.handle(parsed, pid);
        }
    }
}

/// Login results are logged by the root-owned part of sshd. The end of a
/// session is logged by the part that runs as the user who logged in.
fn trusted(event_type: EventType, uid: ?u32) bool {
    return switch (event_type) {
        .auth_success, .auth_failure => uid == 0,
        .connection, .disconnect => uid != null,
    };
}

/// A field that journald itself adds ("_..."), which a program cannot fake.
fn numberField(journal: ?*c.sd_journal, comptime name: [:0]const u8) ?u32 {
    var data: [*c]const u8 = undefined;
    var len: usize = 0;
    if (c.sd_journal_get_data(journal, name, @ptrCast(&data), &len) < 0) return null;
    if (len <= name.len + 1) return null;
    return std.fmt.parseInt(u32, data[name.len + 1 .. len], 10) catch null;
}

test "login results are trusted only from root" {
    try std.testing.expect(trusted(.auth_success, 0));
    try std.testing.expect(!trusted(.auth_success, 1000));
    try std.testing.expect(!trusted(.auth_failure, null));
    try std.testing.expect(trusted(.disconnect, 1000));
}
