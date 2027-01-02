const std = @import("std");
const SSHEvent = @import("../../event.zig").SSHEvent;
const EventType = @import("../../event.zig").EventType;
const Context = @import("../backend.zig").Context;
const BroadcastBuffer = @import("../../ring_buffer.zig").BroadcastBuffer;
const Config = @import("../../config.zig").Config;
const clock = @import("../../clock.zig");

const c = @cImport({
    @cInclude("bpf/libbpf.h");
    @cInclude("bpf/bpf.h");
    @cInclude("pwd.h");
});

/// Must match struct ssh_event in bpf/ssh_monitor.h (no packed attribute).
const BpfEvent = extern struct {
    timestamp: u64,
    event_type: u32,
    pid: u32,
    ppid: u32,
    uid: u32,
    source_port: u16,
    dest_port: u16,
    source_ip: [16]u8,
    comm: [16]u8,
    tracked: u8,
};

const MAX_LINKS = 8;
const MAX_SEEN = 256;

var global_ctx: ?*Context = null;

/// Track session_ids that already emitted auth_success to deduplicate.
var seen_auth: [MAX_SEEN]u64 = [_]u64{0} ** MAX_SEEN;
var seen_count: usize = 0;

/// Dedup disconnect events: multiple sshd processes exit per session
/// (session handler + privsep monitor). Track last disconnect by (IP, port)
/// and suppress duplicates within a short window.
const MAX_SEEN_DC = 32;
const DcKey = struct { ip: [16]u8, port: u16, timestamp: u64 };
var seen_dc: [MAX_SEEN_DC]DcKey = [_]DcKey{.{
    .ip = [_]u8{0} ** 16,
    .port = 0,
    .timestamp = 0,
}} ** MAX_SEEN_DC;
var seen_dc_count: usize = 0;

/// Set when the kernel lacks the hooks that tie a client to its sshd process.
/// Logins then get the address of the latest connection, which is wrong if
/// another client connects in between, but better than nothing.
var guess_client = false;
const ConnInfo = struct { source_ip: [16]u8, source_port: u16 };
var latest_conn: ?ConnInfo = null;

/// Embedded BPF ELF object — compiled at build time by clang.
const bpf_elf = @embedFile("../ssh_monitor.bpf.o");

pub fn run(ctx: *Context) !void {
    global_ctx = ctx;
    guess_client = false;
    defer global_ctx = null;

    const obj = c.bpf_object__open_mem(bpf_elf.ptr, bpf_elf.len, null) orelse {
        std.log.err("ebpf: failed to open BPF object from embedded data", .{});
        return error.Unexpected;
    };
    defer c.bpf_object__close(obj);

    // Override target_port from config before loading
    const rodata = c.bpf_object__find_map_by_name(obj, ".rodata");
    if (rodata) |rd| {
        // The .rodata section contains the volatile const target_port (u16 at offset 0)
        var initial_size: usize = 0;
        const initial_ptr = c.bpf_map__initial_value(rd, &initial_size);
        if (initial_ptr != null and initial_size >= 2) {
            const port: u16 = ctx.config.ssh_port;
            const port_bytes = std.mem.asBytes(&port);
            const dest: [*]u8 = @ptrCast(initial_ptr);
            dest[0] = port_bytes[0];
            dest[1] = port_bytes[1];
            std.log.info("ebpf: set target_port={d} in BPF rodata", .{port});
        }
    }

    if (c.bpf_object__load(obj) != 0) {
        std.log.err("ebpf: failed to load BPF programs (kernel BTF or privileges?)", .{});
        return error.Unexpected;
    }

    // Attach all BPF programs, storing links for cleanup
    var links: [MAX_LINKS]?*c.bpf_link = .{null} ** MAX_LINKS;
    var link_count: usize = 0;
    defer {
        for (links[0..link_count]) |maybe_link| {
            if (maybe_link) |link| _ = c.bpf_link__destroy(link);
        }
    }

    var prog: ?*c.bpf_program = null;
    while (true) {
        prog = c.bpf_object__next_program(obj, prog);
        if (prog == null) break;
        const link = c.bpf_program__attach(prog);
        if (link == null) {
            const name = std.mem.span(c.bpf_program__name(prog));
            const section = std.mem.span(c.bpf_program__section_name(prog));
            if (std.mem.startsWith(u8, section, "kprobe/")) {
                std.log.warn("ebpf: no {s}, client addresses of overlapping logins may be mixed up", .{section});
                guess_client = true;
                continue;
            }
            std.log.err("ebpf: failed to attach program {s}", .{name});
            return error.Unexpected;
        }
        if (link_count < MAX_LINKS) {
            links[link_count] = link;
            link_count += 1;
        }
    }

    // Find the ring buffer map
    const rb_map = c.bpf_object__find_map_by_name(obj, "events") orelse {
        std.log.err("ebpf: 'events' map not found", .{});
        return error.Unexpected;
    };
    const rb_fd = c.bpf_map__fd(rb_map);
    if (rb_fd < 0) return error.Unexpected;

    const rb = c.ring_buffer__new(rb_fd, &handleEvent, null, null) orelse {
        std.log.err("ebpf: failed to create ring buffer", .{});
        return error.Unexpected;
    };
    defer c.ring_buffer__free(rb);

    std.log.info("ebpf: attached {d} programs, listening on port {d}", .{ link_count, ctx.config.ssh_port });

    while (!ctx.stopped()) {
        const ret = c.ring_buffer__poll(rb, 100);
        if (ret < 0 and ret != -4) { // -4 = EINTR, ignore
            std.log.err("ebpf: ring_buffer__poll error: {d}", .{ret});
            return error.Unexpected;
        }
    }
}

fn handleEvent(_: ?*anyopaque, data: ?*anyopaque, _: usize) callconv(.c) c_int {
    const bpf_ev: *const BpfEvent = @ptrCast(@alignCast(data orelse return 0));
    const ctx = global_ctx orelse return 0;

    var ev = SSHEvent{ .backend = .ebpf };
    ev.timestamp = wallClock(bpf_ev.timestamp);
    ev.event_type = switch (bpf_ev.event_type) {
        0 => EventType.connection,
        1 => EventType.auth_success,
        2 => EventType.auth_failure,
        3 => EventType.disconnect,
        else => return 0,
    };
    ev.pid = bpf_ev.pid;
    ev.session_id = if (bpf_ev.ppid != 0) bpf_ev.ppid else bpf_ev.pid;
    ev.source_ip = bpf_ev.source_ip;
    ev.source_port = bpf_ev.source_port;

    // Deduplicate auth_success per session_id — sshd spawns multiple
    // children per login (PAM, motd, shell), only report the first one
    if (ev.event_type == .auth_success) {
        for (seen_auth[0..seen_count]) |sid| {
            if (sid == ev.session_id) return 0;
        }
        if (seen_count < MAX_SEEN) {
            seen_auth[seen_count] = ev.session_id;
            seen_count += 1;
        }
    }
    // On disconnect, clear the session from the seen set
    var logged_in = false;
    if (ev.event_type == .disconnect) {
        for (seen_auth[0..seen_count], 0..) |sid, i| {
            if (sid == ev.session_id) {
                logged_in = true;
                seen_auth[i] = seen_auth[seen_count - 1];
                seen_count -= 1;
                break;
            }
        }
    }

    if (ctx.logins) |logins| {
        if (ev.event_type == .connection) logins.forget(&ev);
        if (ev.event_type == .disconnect and logins.contains(&ev)) logged_in = true;
    }

    // Resolve UID to username via getpwuid. Leave it empty if nobody logged in:
    // on a connection event the UID is meaningless (softirq context), and when
    // a connection watched from its start ends as root without a login, that
    // is sshd turning the client away.
    const nobody = ev.event_type == .connection or
        (ev.event_type == .disconnect and bpf_ev.uid == 0 and bpf_ev.tracked != 0 and !logged_in);
    if (!nobody) {
        const pw = c.getpwuid(bpf_ev.uid);
        if (pw != null) {
            const name = std.mem.sliceTo(pw.*.pw_name, 0);
            ev.setUsername(name);
        }
    }


    if (ev.event_type == .connection) {
        latest_conn = .{ .source_ip = ev.source_ip, .source_port = ev.source_port };
    }

    if (ev.event_type != .connection and !ev.hasSourceIP()) {
        if (guess_client) {
            if (latest_conn) |conn| {
                ev.source_ip = conn.source_ip;
                ev.source_port = conn.source_port;
            }
        } else if (nobody and std.mem.eql(u8, std.mem.sliceTo(&bpf_ev.comm, 0), "sshd")) {
            // No client, no login: a helper that sshd forked for itself
            return 0;
        }
    }

    // Skip priv-sep noise: username "sshd" means it's an internal sshd
    // process (privsep child), not a real user session. The privsep child
    // runs as the sshd system user (UID 74 on Fedora, varies by distro).
    if (ev.event_type == .auth_success or ev.event_type == .disconnect) {
        if (std.mem.startsWith(u8, ev.usernameSlice(), "sshd")) return 0;
    }

    // Dedup disconnect: multiple sshd processes exit per session teardown
    // (session handler + privsep monitor). Suppress duplicates by (IP, port).
    if (ev.event_type == .disconnect) {
        const dc_window: u64 = 5 * std.time.ns_per_s;
        const dc_scan_len = @min(seen_dc_count, MAX_SEEN_DC);
        for (seen_dc[0..dc_scan_len]) |*dk| {
            if (std.mem.eql(u8, &dk.ip, &ev.source_ip) and dk.port == ev.source_port and
                bpf_ev.timestamp -| dk.timestamp < dc_window)
            {
                return 0; // duplicate within window
            }
        }
        // Record this disconnect (circular buffer)
        const idx = seen_dc_count % MAX_SEEN_DC;
        seen_dc[idx] = .{ .ip = ev.source_ip, .port = ev.source_port, .timestamp = bpf_ev.timestamp };
        seen_dc_count +%= 1;
    }

    ctx.emit(ev);
    return 0;
}

// Tests for the classifier the BPF probe uses in handle_exit. The header is
// plain C, so the same code runs here without loading anything in the kernel.
const probe = @cImport(@cInclude("sshd_process.h"));

const Process = struct { comm: []const u8, parent: []const u8, known_session: bool = false };

fn isSessionProcess(comptime p: Process) bool {
    // Kernel comm buffers are 16 bytes, NUL-padded.
    const comm = comptime commBuffer(p.comm);
    const parent = comptime commBuffer(p.parent);
    return probe.is_ssh_session_process(&comm, &parent, @intFromBool(p.known_session)) != 0;
}

fn commBuffer(comptime name: []const u8) [16]u8 {
    return (name ++ [_]u8{0} ** (16 - name.len)).*;
}

test "sshd config check run by another program is not a session" {
    try std.testing.expect(!isSessionProcess(.{ .comm = "sshd", .parent = "clarion-agent" }));
    try std.testing.expect(!isSessionProcess(.{ .comm = "sshd", .parent = "bash" }));
}

test "sshd config check run as an ssh remote command is not a session (OpenSSH 9.8+)" {
    try std.testing.expect(!isSessionProcess(.{ .comm = "sshd", .parent = "sshd-session" }));
}

test "sshd listener stopping is not a session" {
    try std.testing.expect(!isSessionProcess(.{ .comm = "sshd", .parent = "systemd" }));
}

test "sshd helper programs are not sessions" {
    try std.testing.expect(!isSessionProcess(.{ .comm = "sshd-keygen", .parent = "systemd" }));
    // Exits as soon as authentication finishes, while the session goes on.
    try std.testing.expect(!isSessionProcess(.{ .comm = "sshd-auth", .parent = "sshd-session" }));
}

test "sshd-session is a session (OpenSSH 9.8+)" {
    try std.testing.expect(isSessionProcess(.{ .comm = "sshd-session", .parent = "sshd" }));
    try std.testing.expect(isSessionProcess(.{ .comm = "sshd-session", .parent = "sshd-session" }));
}

test "sshd-session orphaned by a listener restart is still a session" {
    try std.testing.expect(isSessionProcess(.{ .comm = "sshd-session", .parent = "systemd" }));
}

test "sshd forked by sshd is a session (OpenSSH before 9.8)" {
    try std.testing.expect(isSessionProcess(.{ .comm = "sshd", .parent = "sshd" }));
}

test "sshd orphaned by a listener restart is still a session (OpenSSH before 9.8)" {
    try std.testing.expect(isSessionProcess(.{ .comm = "sshd", .parent = "systemd", .known_session = true }));
}

test "user command started by sshd is not a session" {
    try std.testing.expect(!isSessionProcess(.{ .comm = "bash", .parent = "sshd", .known_session = true }));
}

/// Convert bpf_ktime_get_ns(), which counts from boot, to the date the other
/// backends report. Done per event so that clock changes do not add up.
fn wallClock(ktime_ns: u64) u64 {
    const now: u64 = @intCast(@max(@as(i128, 0), std.time.nanoTimestamp()));
    const uptime_ns = clock.monotonic();
    return now -| (uptime_ns -| ktime_ns);
}

test "BpfEvent matches struct ssh_event" {
    const h = @cImport({
        @cInclude("linux/types.h");
        @cInclude("ssh_monitor.h");
    });
    try std.testing.expectEqual(@sizeOf(h.struct_ssh_event), @sizeOf(BpfEvent));
    inline for (@typeInfo(BpfEvent).@"struct".fields) |f| {
        try std.testing.expectEqual(@offsetOf(h.struct_ssh_event, f.name), @offsetOf(BpfEvent, f.name));
    }
}

/// Feeds probe events through handleEvent and collects what it emits.
const TestFeed = struct {
    ring: BroadcastBuffer(SSHEvent),
    config: Config = .{},
    stop: std.atomic.Value(bool) = .init(false),
    ctx: Context = undefined,
    out: BroadcastBuffer(SSHEvent).Consumer = undefined,

    fn start(self: *TestFeed) void {
        seen_count = 0;
        seen_dc_count = 0;
        seen_dc = @splat(.{ .ip = @splat(0), .port = 0, .timestamp = 0 });
        latest_conn = null;
        guess_client = false;
        self.ctx = .{ .ring = &self.ring, .config = &self.config, .should_stop = &self.stop };
        self.out = self.ring.consumer();
        global_ctx = &self.ctx;
    }

    fn finish(self: *TestFeed) void {
        global_ctx = null;
        self.ring.deinit();
    }

    fn send(self: *TestFeed, kind: EventType, pid: u32, ip: [16]u8, port: u16) ?SSHEvent {
        var ev = BpfEvent{
            .timestamp = 1000,
            .event_type = @intFromEnum(kind),
            .pid = pid,
            .ppid = 0,
            .uid = 0,
            .source_port = port,
            .dest_port = 22,
            .source_ip = ip,
            .comm = @splat(0),
            .tracked = 1,
        };
        _ = handleEvent(null, &ev, @sizeOf(BpfEvent));
        return self.out.pop();
    }
};

const unknown_ip: [16]u8 = @splat(0);

fn testIPv6(net: u8, host: u8) [16]u8 {
    return .{ 0xfd, net } ++ [_]u8{0} ** 13 ++ .{host};
}

test "IPv6 client address survives from connect to disconnect" {
    var feed = TestFeed{ .ring = try .init(std.testing.allocator, 16) };
    feed.start();
    guess_client = true;
    defer feed.finish();

    const client = testIPv6(0, 5);
    try std.testing.expectEqual(client, feed.send(.connection, 1, client, 4000).?.source_ip);
    const login = feed.send(.auth_success, 2, unknown_ip, 0).?;
    try std.testing.expectEqual(client, login.source_ip);
    try std.testing.expectEqual(4000, login.source_port);
    try std.testing.expectEqual(client, feed.send(.disconnect, 2, client, 4000).?.source_ip);
}

test "disconnects of IPv6 clients differing only in the prefix are both reported" {
    var feed = TestFeed{ .ring = try .init(std.testing.allocator, 16) };
    feed.start();
    defer feed.finish();

    try std.testing.expect(feed.send(.disconnect, 1, testIPv6(1, 5), 4000) != null);
    try std.testing.expect(feed.send(.disconnect, 2, testIPv6(2, 5), 4000) != null);
    try std.testing.expect(feed.send(.disconnect, 3, testIPv6(2, 5), 4000) == null); // duplicate
}

test "login after many connections gets the latest client, not an old one" {
    var feed = TestFeed{ .ring = try .init(std.testing.allocator, 16) };
    feed.start();
    guess_client = true;
    defer feed.finish();

    for (0..100) |i| _ = feed.send(.connection, 1, testIPv6(1, 1), @intCast(1000 + i));
    _ = feed.send(.connection, 1, testIPv6(2, 9), 4000);
    const login = feed.send(.auth_success, 2, unknown_ip, 0).?;
    try std.testing.expectEqual(testIPv6(2, 9), login.source_ip);
    try std.testing.expectEqual(4000, login.source_port);
}

test "event time is a real date, not time since boot" {
    var feed = TestFeed{ .ring = try .init(std.testing.allocator, 16) };
    feed.start();
    defer feed.finish();

    const before: u64 = @intCast(std.time.nanoTimestamp());
    const ev = feed.send(.connection, 1, testIPv6(0, 5), 4000).?;
    const uptime_ns = clock.monotonic();
    // send() stamps probe events 1000 ns after boot
    try std.testing.expect(ev.timestamp +| uptime_ns >= before);
    try std.testing.expect(ev.timestamp <= @as(u64, @intCast(std.time.nanoTimestamp())));
}

test "client that never logged in is not reported as root" {
    var feed = TestFeed{ .ring = try .init(std.testing.allocator, 16) };
    feed.start();
    defer feed.finish();

    const rejected = feed.send(.disconnect, 7, testIPv6(0, 5), 4000).?;
    try std.testing.expectEqualStrings("", rejected.usernameSlice());

    _ = feed.send(.auth_success, 8, testIPv6(0, 6), 4001);
    const root_session = feed.send(.disconnect, 8, testIPv6(0, 6), 4001).?;
    try std.testing.expectEqualStrings("root", root_session.usernameSlice());
}

test "unknown client is not guessed when the probe tracks clients" {
    var feed = TestFeed{ .ring = try .init(std.testing.allocator, 16) };
    feed.start();
    defer feed.finish();

    _ = feed.send(.connection, 1, testIPv6(0, 5), 4000);
    const login = feed.send(.auth_success, 2, unknown_ip, 0).?;
    try std.testing.expect(!login.hasSourceIP());
}
