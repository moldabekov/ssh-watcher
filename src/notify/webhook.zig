const std = @import("std");
const builtin = @import("builtin");
const http = std.http;
const posix = std.posix;
const SSHEvent = @import("../event.zig").SSHEvent;
const WebhookEndpoint = @import("../config.zig").WebhookEndpoint;
const template = @import("../template.zig");
const json = @import("../json.zig");
const clock = @import("../clock.zig");
const child_process = @import("../child.zig");
const sink = @import("sink.zig");
const alerts = @import("alerts.zig");

const MAX_PAYLOAD = 4096;
const MAX_MESSAGE = MAX_PAYLOAD + 2048;
const MAX_RETRY_DELAY_S = 30;
/// Logins are worth more effort than `max_retries`, e.g. during an outage.
const LOGIN_RETRY_NS: u64 = 60 * 60 * std.time.ns_per_s;
const SHUTDOWN_NS: u64 = 10 * std.time.ns_per_s;

/// Sends the alerts of one endpoint. Each endpoint has two of these, one only
/// for logins, each in its own thread: neither another endpoint that is down
/// nor a queue of other alerts can then delay a login.
pub const Sender = struct {
    queue: alerts.AlertQueue,
    endpoint: WebhookEndpoint,
    /// Shared by the two senders of an endpoint. Set while a login is refused
    /// because of too many requests; the other sender then pauses.
    login_refused: *std.atomic.Value(bool),
    /// Set while shutting down; limits all remaining attempts together.
    stop_deadline: ?u64 = null,

    pub fn run(self: *Sender) void {
        const ctx = self.queue.source.sink_ctx;
        while (!ctx.stopped()) {
            self.idle();
            if (self.isLoginSender() or !self.login_refused.load(.acquire)) {
                if (self.queue.pop()) |ev| {
                    self.deliver(&ev);
                    continue;
                }
            }
            std.Thread.sleep(50 * std.time.ns_per_ms);
        }

        self.queue.collectRest(clock.monotonic());
        while (self.queue.popForShutdown()) |ev| self.deliverLast(&ev);
    }

    /// One try, while there is time left before the daemon has to be gone.
    fn deliverLast(self: *Sender, ev: *const SSHEvent) void {
        if (self.stop_deadline == null) self.stop_deadline = clock.monotonic() + SHUTDOWN_NS;
        if (self.attempt(ev) != .delivered) self.reportLost(ev, "shutting down");
    }

    fn reportLost(self: *const Sender, ev: *const SSHEvent, reason: []const u8) void {
        std.log.err("webhook: {s}, {s} alert not delivered to {s}", .{
            reason, ev.event_type.toString(), logName(self.endpoint.url),
        });
    }

    /// Called often while a delivery is in progress.
    pub fn idle(self: *Sender) void {
        self.queue.collect(clock.monotonic());
    }

    fn isLoginSender(self: *const Sender) bool {
        return self.queue.source.which == .logins;
    }

    fn deliver(self: *Sender, ev: *const SSHEvent) void {
        const start = clock.monotonic();
        defer if (self.isLoginSender()) self.login_refused.store(false, .release);
        var tries: u32 = 0;
        while (true) {
            const outcome = self.attempt(ev);
            if (outcome == .delivered) return;
            tries += 1;
            if (self.isLoginSender()) self.login_refused.store(outcome == .too_many_requests, .release);

            const keep_trying = if (self.isLoginSender() and outcome != .rejected)
                clock.monotonic() - start < LOGIN_RETRY_NS
            else
                tries <= @min(self.endpoint.max_retries, 10);
            if (!keep_trying) break;
            if (!self.pause(retryDelay(tries, outcome))) return self.deliverLast(ev);
        }
        self.reportLost(ev, "retries exhausted");
    }

    /// Returns false if the daemon is stopping.
    fn pause(self: *Sender, seconds: u32) bool {
        const end = clock.monotonic() + @as(u64, seconds) * std.time.ns_per_s;
        while (clock.monotonic() < end) {
            if (self.queue.source.sink_ctx.stopped()) return false;
            self.idle();
            std.Thread.sleep(50 * std.time.ns_per_ms);
        }
        return true;
    }

    /// One delivery attempt, over after `timeout_seconds` whatever happens. It
    /// runs in a helper process, because nothing else can interrupt a name
    /// lookup, connection or TLS handshake that hangs.
    fn attempt(self: *Sender, ev: *const SSHEvent) Outcome {
        var payload_buf: [MAX_PAYLOAD]u8 = undefined;
        const payload = buildPayload(self.endpoint, ev, &payload_buf) catch |err| {
            std.log.err("webhook: cannot build the message for {s}: {}", .{ logName(self.endpoint.url), err });
            return .rejected;
        };
        return self.runHelper(payload) catch |err| {
            std.log.err("webhook: cannot start the delivery to {s}: {}", .{ logName(self.endpoint.url), err });
            return .failed;
        };
    }

    fn runHelper(self: *Sender, payload: []const u8) !Outcome {
        var timeout_ns = @as(u64, @max(self.endpoint.timeout_seconds, 1)) * std.time.ns_per_s;
        if (self.stop_deadline) |deadline| {
            timeout_ns = @min(timeout_ns, deadline -| clock.monotonic());
            if (timeout_ns == 0) return .failed;
        }
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        // The link still works after an upgrade replaced the file
        const exe = if (builtin.os.tag == .linux) "/proc/self/exe" else try std.fs.selfExePath(&path_buf);
        var child = std.process.Child.init(&.{ exe, HELPER_ARG }, std.heap.page_allocator);
        child.stdin_behavior = .Pipe;
        child.stdout_behavior = .Ignore;
        try child.spawn();

        // Via stdin: arguments are visible to every user, and the URL is secret.
        // With its length, because another process started at the same moment
        // may hold the pipe open, so that the helper would wait for the end.
        const stdin = child.stdin.?;
        var message_buf: [MAX_MESSAGE]u8 = undefined;
        if (frame(self.endpoint.url, payload, &message_buf)) |message| {
            stdin.writeAll(message) catch {}; // it died: the exit code will tell
        } else |_| {}
        stdin.close();
        child.stdin = null;

        const code = child_process.waitWithTimeout(&child, timeout_ns, self) orelse {
            std.log.warn("webhook: no answer from {s} within {d} s", .{ logName(self.endpoint.url), timeout_ns / std.time.ns_per_s });
            return .failed;
        };
        return std.meta.intToEnum(Outcome, code) catch .failed;
    }
};

/// Result of an attempt, also the exit code of the helper process.
const Outcome = enum(u8) {
    delivered = 0,
    /// No or a broken answer, or a server error: may work later.
    failed = 10,
    /// The service does not accept this message; repeating it is pointless.
    rejected = 11,
    too_many_requests = 12,

    fn fromStatus(status: http.Status) Outcome {
        return switch (status.class()) {
            .success => .delivered,
            .client_error => switch (status) {
                .too_many_requests => .too_many_requests,
                .request_timeout => .failed,
                else => .rejected,
            },
            else => .failed,
        };
    }
};

fn retryDelay(tries: u32, outcome: Outcome) u32 {
    const backoff = @as(u32, 1) << @intCast(@min(tries - 1, 5));
    // Services that limit requests usually count them per minute
    const wanted = if (outcome == .too_many_requests) backoff * 5 else backoff;
    return @min(wanted, MAX_RETRY_DELAY_S);
}

pub const HELPER_ARG = "--send-webhook";

/// Entry point of the helper process: URL and message on stdin, result as
/// exit code.
pub fn helperMain() u8 {
    var buf: [MAX_MESSAGE]u8 = undefined;
    const message = readFramed(std.fs.File.stdin(), &buf) catch return @intFromEnum(Outcome.rejected);
    const newline = std.mem.indexOfScalar(u8, message, '\n') orelse return @intFromEnum(Outcome.rejected);
    const url = message[0..newline];
    const status = post(url, message[newline + 1 ..]) catch |err| {
        std.log.warn("webhook: {s}: {}", .{ logName(url), err });
        return @intFromEnum(Outcome.failed);
    };
    const outcome = Outcome.fromStatus(status);
    if (outcome != .delivered) std.log.warn("webhook: {s} answered {d}", .{ logName(url), @intFromEnum(status) });
    return @intFromEnum(outcome);
}

/// A 4-byte length, then "<url>\n<payload>".
fn frame(url: []const u8, payload: []const u8, buf: []u8) ![]const u8 {
    const message = try std.fmt.bufPrint(buf[4..], "{s}\n{s}", .{ url, payload });
    std.mem.writeInt(u32, buf[0..4], @intCast(message.len), .little);
    return buf[0 .. 4 + message.len];
}

fn readFramed(file: std.fs.File, buf: []u8) ![]const u8 {
    if (try file.readAll(buf[0..4]) != 4) return error.EndOfStream;
    const len = std.mem.readInt(u32, buf[0..4], .little);
    if (len > buf.len) return error.MessageTooLong;
    if (try file.readAll(buf[0..len]) != len) return error.EndOfStream;
    return buf[0..len];
}

fn post(url: []const u8, payload: []const u8) !http.Status {
    var client: http.Client = .{ .allocator = std.heap.page_allocator };
    defer client.deinit();
    const result = try client.fetch(.{
        .location = .{ .url = url },
        .method = .POST,
        .payload = payload,
        .keep_alive = false,
        .extra_headers = &.{
            .{ .name = "Content-Type", .value = "application/json" },
        },
    });
    return result.status;
}

/// How to name an endpoint in our log. Webhook URLs contain the secret that
/// allows posting (Slack, Discord, Telegram), so never log more than the host.
fn logName(url: []const u8) []const u8 {
    const uri = std.Uri.parse(url) catch return "invalid URL";
    const host = uri.host orelse return "invalid URL";
    return switch (host) {
        .raw, .percent_encoded => |name| name,
    };
}

fn buildPayload(ep: WebhookEndpoint, ev: *const SSHEvent, buf: []u8) ![]const u8 {
    if (ep.payload_template) |tmpl| return template.expandJsonSafe(tmpl, ev, buf);
    return defaultPayload(ev, buf);
}

pub fn defaultPayload(ev: *const SSHEvent, buf: []u8) ![]const u8 {
    var ip_buf: [46]u8 = undefined;
    const ip = ev.formatIP(&ip_buf) catch "unknown";

    var stream = std.io.fixedBufferStream(buf);
    const writer = stream.writer();
    try writer.print("{{\"timestamp\":{d},\"event_type\":\"{s}\",\"source_ip\":\"{s}\",\"source_port\":{d},\"username\":\"", .{
        ev.timestamp, ev.event_type.toString(), ip, ev.source_port,
    });
    try json.writeEscaped(writer, ev.usernameSlice());
    try writer.print("\",\"pid\":{d},\"session_id\":{d},\"hostname\":\"", .{ ev.pid, ev.session_id });
    try json.writeEscaped(writer, template.getHostname());
    try writer.print("\",\"count\":{d}}}", .{if (ev.repeated) |r| r.count else 1});
    return stream.getWritten();
}

test "defaultPayload" {
    var ev = SSHEvent{};
    ev.event_type = .auth_failure;
    ev.setIPv4(1, 2, 3, 4);
    ev.setUsername("admin");
    var buf: [1024]u8 = undefined;
    const p = try defaultPayload(&ev, &buf);
    try std.testing.expect(std.mem.indexOf(u8, p, "\"auth_failure\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, p, "\"admin\"") != null);
}

test "defaultPayload escapes special chars" {
    var ev = SSHEvent{};
    ev.event_type = .auth_failure;
    ev.setUsername("user\"with\\quotes");
    var buf: [1024]u8 = undefined;
    const p = try defaultPayload(&ev, &buf);
    try std.testing.expect(std.mem.indexOf(u8, p, "user\\\"with\\\\quotes") != null);
}

test "webhook secrets stay out of the log" {
    try std.testing.expectEqualStrings("hooks.slack.com", logName("https://hooks.slack.com/services/T0/B0/secret"));
    try std.testing.expectEqualStrings("api.telegram.org", logName("https://api.telegram.org/bot123:secret/sendMessage?chat_id=1"));
    try std.testing.expectEqualStrings("example.org", logName("https://user:secret@example.org:8443/x"));
    try std.testing.expectEqualStrings("invalid URL", logName("hooks.slack.com/services/secret"));
}

test "only temporary errors are worth repeating for long" {
    try std.testing.expectEqual(Outcome.delivered, Outcome.fromStatus(.no_content));
    try std.testing.expectEqual(Outcome.too_many_requests, Outcome.fromStatus(.too_many_requests));
    try std.testing.expectEqual(Outcome.failed, Outcome.fromStatus(.bad_gateway));
    try std.testing.expectEqual(Outcome.rejected, Outcome.fromStatus(.not_found));
}

test "retries slow down, more so after too many requests" {
    try std.testing.expectEqual(1, retryDelay(1, .failed));
    try std.testing.expectEqual(4, retryDelay(3, .failed));
    try std.testing.expectEqual(MAX_RETRY_DELAY_S, retryDelay(500, .failed));
    try std.testing.expectEqual(5, retryDelay(1, .too_many_requests));
}

test "the helper gets its message while the pipe is still open" {
    const pipe = try posix.pipe();
    defer posix.close(pipe[0]);
    defer posix.close(pipe[1]);
    var out: [MAX_MESSAGE]u8 = undefined;
    _ = try posix.write(pipe[1], try frame("https://example.org/x", "{\"a\":1}", &out));
    var in: [MAX_MESSAGE]u8 = undefined;
    try std.testing.expectEqualStrings("https://example.org/x\n{\"a\":1}", try readFramed(.{ .handle = pipe[0] }, &in));
}
