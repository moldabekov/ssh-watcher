const std = @import("std");
const builtin = @import("builtin");
const SSHEvent = @import("../event.zig").SSHEvent;
const EventType = @import("../event.zig").EventType;
const BroadcastBuffer = @import("../ring_buffer.zig").BroadcastBuffer;
const Config = @import("../config.zig").Config;
const Logins = @import("logins.zig").Logins;

const is_linux = builtin.os.tag == .linux;
const is_macos = builtin.os.tag == .macos;

pub const Context = struct {
    ring: *BroadcastBuffer(SSHEvent),
    config: *const Config,
    should_stop: *std.atomic.Value(bool),
    /// Pass on only these kinds of events (null = all).
    only: ?std.EnumSet(EventType) = null,
    /// Set while two sources report logins, to report each of them once.
    logins: ?*Logins = null,
    /// Count parser misses there instead of here.
    parent: ?*Context = null,
    /// Count of log lines that the parser received but could not extract
    /// an SSH event from. A rising counter indicates either a sshd log
    /// format change upstream (Apple patches, OpenSSH version bump) or
    /// unrelated process chatter leaking through a loose filter. Exposed
    /// via SIGUSR1 status dump.
    parse_misses: std.atomic.Value(u64) = .{ .raw = 0 },

    pub fn emit(self: *Context, ev: SSHEvent) void {
        if (self.only) |wanted| {
            if (!wanted.contains(ev.event_type)) return;
        }
        if (ev.event_type == .auth_success) {
            if (self.logins) |logins| if (!logins.add(&ev)) return;
        }
        self.ring.push(ev);
    }

    pub fn stopped(self: *Context) bool {
        return self.should_stop.load(.acquire);
    }

    pub fn parseMiss(self: *Context) void {
        const target = self.parent orelse self;
        _ = target.parse_misses.fetchAdd(1, .monotonic);
    }
};

pub const BackendType = enum(u8) {
    // Linux
    ebpf,
    journal,
    logfile,
    utmp,
    // macOS
    logstream,
    audit_bsm,
    utmpx_bsd,
};

pub const BackendSet = std.EnumSet(BackendType);

/// What "auto" tries, best first.
const auto_order: []const BackendType = if (is_linux)
    &.{ .ebpf, .journal, .logfile, .utmp }
else if (is_macos)
    &.{ .logstream, .utmpx_bsd }
else
    &.{};

/// Pick the backend to run, leaving out those that already failed. An
/// explicitly configured backend is never replaced by another one.
pub fn select(config: *const Config, failed: BackendSet) ?BackendType {
    if (config.backend != .auto) {
        const wanted = std.meta.stringToEnum(BackendType, @tagName(config.backend)) orelse return null;
        return if (!failed.contains(wanted) and available(wanted)) wanted else null;
    }
    for (auto_order) |candidate| {
        if (!failed.contains(candidate) and available(candidate)) return candidate;
    }
    return null;
}

/// Whether this system has what the backend needs. It can still fail to start.
pub fn available(backend: BackendType) bool {
    return switch (backend) {
        .ebpf => is_linux and checkPath("/sys/kernel/btf/vmlinux"),
        .journal => is_linux and checkPath("/run/systemd/system") and checkPath(@import("linux/journal.zig").JOURNALCTL),
        .logfile => is_linux and (checkPath("/var/log/auth.log") or checkPath("/var/log/secure")),
        .utmp => is_linux and checkPath("/var/run/utmp"),
        .logstream => is_macos and checkPath(MACOS_LOG_BIN),
        // Stub: starting it reports that it is not implemented
        .audit_bsm => is_macos,
        .utmpx_bsd => is_macos,
    };
}

/// What the user should know when a last-resort backend is all there is.
pub fn limitation(backend: BackendType) ?[]const u8 {
    return switch (backend) {
        .utmp => "it reports no failed logins, and nothing at all on systems that no longer write utmp",
        .utmpx_bsd => "it is deprecated since macOS 10.9 and may report nothing; prefer 'logstream'",
        else => null,
    };
}

// Named constants for probe path checks. Extracted for grep-ability and to
// stay in sync with the actual exec paths used by each backend.
const MACOS_LOG_BIN = "/usr/bin/log";

fn checkPath(path: []const u8) bool {
    std.fs.accessAbsolute(path, .{}) catch return false;
    return true;
}

test "auto moves on to another backend when one failed" {
    const config = Config{};
    const first = select(&config, .initEmpty()) orelse return error.SkipZigTest;
    const second = select(&config, .initOne(first));
    try std.testing.expect(second == null or second.? != first);
    try std.testing.expectEqual(null, select(&config, .initFull()));
}

test "a configured backend is not replaced when it failed" {
    const first = select(&Config{}, .initEmpty()) orelse return error.SkipZigTest;
    const name = std.meta.stringToEnum(@FieldType(Config, "backend"), @tagName(first)).?;
    const config = Config{ .backend = name };
    try std.testing.expectEqual(first, select(&config, .initEmpty()));
    try std.testing.expectEqual(null, select(&config, .initOne(first)));
}
