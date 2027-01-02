// sshd log parser, shared by the log-based backends. Message formats (stock
// OpenSSH; "authenticating"/"invalid user" since 7.x):
//   "Accepted <method> for <user> from <ip> port <port> ssh2..."
//   "Failed <method> for [invalid user ]<user> from <ip> port <port> ssh2"
//   "Connection closed|reset by [[authenticating|invalid] user <user> ]<ip> port <port>"
//   "Disconnected from [[authenticating|invalid] user <user> ]<ip> port <port>"
//   "Disconnecting authenticating|invalid user <user> <ip> port <port>: Too many authentication failures"
//
// <user> is whatever the client sent, spaces included, so it can contain text
// that looks like any of these messages. Only match keywords at the start of
// the message, and look for the address from the end. (sshd cuts long names
// itself, so the address is never pushed out of the message.)
//
// macOS ships an Apple-patched OpenSSH; message text has historically
// matched stock sshd. If Apple diverges (or OpenSSH bumps major versions),
// the parser may silently stop producing events — Context.parse_misses
// in backend.zig is surfaced via SIGUSR1 to detect this.
const std = @import("std");
const EventType = @import("../event.zig").EventType;

pub const ParseResult = struct {
    event_type: EventType,
    username: []const u8,
    ip: []const u8,
    port: ?[]const u8,
    pid: ?u32 = null,
    /// The line ends the connection, as opposed to one login attempt on it.
    closes_connection: bool = false,
};

/// Parse a log file line: "<date> <host> sshd[<pid>]: <message>".
pub fn parseLine(line: []const u8) ?ParseResult {
    const process = findProcess(line) orelse return null;
    var result = parseMessage(process.message) orelse return null;
    result.pid = process.pid;
    return result;
}

/// Parse the bare sshd message, without any prefix.
pub fn parseMessage(msg: []const u8) ?ParseResult {
    if (stripPrefix(msg, "Accepted ")) |rest| return parseAccepted(rest);
    if (stripPrefix(msg, "Failed ")) |rest| return parseFailed(rest);
    inline for (.{ "Connection closed by ", "Connection reset by ", "Disconnected from " }) |prefix| {
        if (stripPrefix(msg, prefix)) |rest| return parseClosing(rest);
    }
    if (stripPrefix(msg, "Disconnecting ")) |rest| {
        _ = loginUser(rest) orelse return null;
        inline for (.{ "", " [preauth]" }) |suffix| {
            const reason = ": Too many authentication failures" ++ suffix;
            if (std.mem.endsWith(u8, rest, reason)) return parseClosing(rest[0 .. rest.len - reason.len]);
        }
        // Other reasons quote user names as well: the address is ambiguous
        return .{ .event_type = .auth_failure, .username = "", .ip = "", .port = null, .closes_connection = true };
    }
    if (stripPrefix(msg, "message repeated ")) |rest| {
        // rsyslog: "message repeated 2 times: [ <message>]"
        const start = std.mem.indexOf(u8, rest, " times: [ ") orelse return null;
        if (!std.mem.endsWith(u8, rest, "]")) return null;
        return parseMessage(rest[start + " times: [ ".len .. rest.len - 1]);
    }
    return null;
}

/// "<method> for <user> from <ip> port <port> ssh2[: <key>]". The user exists,
/// so its name is harmless, while a certificate's key id may contain " from ".
fn parseAccepted(rest: []const u8) ?ParseResult {
    const user_start = (std.mem.indexOf(u8, rest, " for ") orelse return null) + " for ".len;
    const user_len = std.mem.indexOf(u8, rest[user_start..], " from ") orelse return null;
    return parseAttempt(.auth_success, rest[user_start..], user_len);
}

/// "<method> for [invalid user ]<user> from <ip> port <port> ssh2"
fn parseFailed(rest: []const u8) ?ParseResult {
    // Other methods log every key the client offers; if none works, the line
    // closing the connection reports the failure once.
    if (!std.mem.startsWith(u8, rest, "password for ") and
        !std.mem.startsWith(u8, rest, "keyboard-interactive")) return null;
    const user_start = (std.mem.indexOf(u8, rest, " for ") orelse return null) + " for ".len;
    const user = stripPrefix(rest[user_start..], "invalid user ") orelse rest[user_start..];
    const user_len = std.mem.lastIndexOf(u8, user, " from ") orelse return null;
    return parseAttempt(.auth_failure, user, user_len);
}

fn parseAttempt(event_type: EventType, text: []const u8, user_len: usize) ?ParseResult {
    const address = text[user_len + " from ".len ..];
    const ip_len = std.mem.indexOf(u8, address, " port ") orelse return null;
    return .{
        .event_type = event_type,
        .username = text[0..user_len],
        .ip = address[0..ip_len],
        .port = leadingDigits(address[ip_len + " port ".len ..]) orelse return null,
    };
}

/// "[[authenticating|invalid] user <user> ]<ip> port <port>[ [preauth]]"
fn parseClosing(rest: []const u8) ?ParseResult {
    const login_user = loginUser(rest);
    const client = login_user orelse stripPrefix(rest, "user ") orelse rest;
    const port_pos = std.mem.lastIndexOf(u8, client, " port ") orelse return null;
    const user_and_ip = client[0..port_pos];
    const space = std.mem.lastIndexOfScalar(u8, user_and_ip, ' ');
    return .{
        // Still authenticating when the connection ended: nobody got in
        .event_type = if (login_user != null) .auth_failure else .disconnect,
        .username = if (space) |i| user_and_ip[0..i] else "",
        .ip = if (space) |i| user_and_ip[i + 1 ..] else user_and_ip,
        .port = leadingDigits(client[port_pos + " port ".len ..]) orelse return null,
        .closes_connection = true,
    };
}

/// What follows "authenticating user " or "invalid user ", if the client was
/// still logging in.
fn loginUser(rest: []const u8) ?[]const u8 {
    return stripPrefix(rest, "authenticating user ") orelse stripPrefix(rest, "invalid user ");
}

const Process = struct { pid: ?u32, message: []const u8 };

/// Locate the "sshd[<pid>]" that logged the line. It follows the date and host;
/// after another program's tag ("sudo[9]: ", "app: ") it is part of a message.
fn findProcess(line: []const u8) ?Process {
    var name_end: ?usize = null;
    inline for (.{ "sshd[", "sshd-session[", "sshd-auth[" }) |name| {
        if (std.mem.indexOf(u8, line, name)) |pos| {
            const before = line[0..pos];
            const is_tag = std.mem.indexOfScalar(u8, before, '[') == null and std.mem.indexOf(u8, before, ": ") == null;
            if (is_tag) name_end = pos + name.len;
        }
    }
    const pid_start = name_end orelse return null;
    const pid_end = std.mem.indexOfScalarPos(u8, line, pid_start, ']') orelse return null;
    const digits = leadingDigits(line[pid_start..pid_end]) orelse "";
    var message = std.mem.trimLeft(u8, line[pid_end + 1 ..], ": ");
    // macOS `log stream` adds "(library) [subsystem:category]"
    while (message.len > 0 and (message[0] == '(' or message[0] == '[')) {
        const close: u8 = if (message[0] == '(') ')' else ']';
        const end = std.mem.indexOfScalar(u8, message, close) orelse break;
        message = std.mem.trimLeft(u8, message[end + 1 ..], ": ");
    }
    return .{ .pid = std.fmt.parseInt(u32, digits, 10) catch null, .message = message };
}

fn stripPrefix(text: []const u8, prefix: []const u8) ?[]const u8 {
    return if (std.mem.startsWith(u8, text, prefix)) text[prefix.len..] else null;
}

fn leadingDigits(text: []const u8) ?[]const u8 {
    const len = std.mem.indexOfNone(u8, text, "0123456789") orelse text.len;
    return if (len == 0) null else text[0..len];
}

test "parse accepted password" {
    const r = parseLine("Apr 14 12:00:00 host sshd[1234]: Accepted password for root from 192.168.1.1 port 54321 ssh2").?;
    try std.testing.expectEqual(EventType.auth_success, r.event_type);
    try std.testing.expectEqualStrings("root", r.username);
    try std.testing.expectEqualStrings("192.168.1.1", r.ip);
    try std.testing.expectEqualStrings("54321", r.port.?);
    try std.testing.expectEqual(@as(?u32, 1234), r.pid);
}

test "parse failed password" {
    const r = parseLine("sshd[9999]: Failed password for root from 10.0.0.1 port 22222 ssh2").?;
    try std.testing.expectEqual(EventType.auth_failure, r.event_type);
    try std.testing.expectEqualStrings("root", r.username);
}

test "parse failed invalid user" {
    const r = parseLine("sshd[9999]: Failed password for invalid user nobody from 10.0.0.1 port 22222 ssh2").?;
    try std.testing.expectEqualStrings("nobody", r.username);
}

test "parse disconnected from user" {
    const r = parseLine("sshd[1111]: Disconnected from user root 192.168.1.1 port 54321").?;
    try std.testing.expectEqual(EventType.disconnect, r.event_type);
    try std.testing.expectEqualStrings("root", r.username);
}

test "parse connection closed" {
    const r = parseLine("sshd[2222]: Connection closed by 10.0.0.1 port 12345").?;
    try std.testing.expectEqual(EventType.disconnect, r.event_type);
}

test "parse connection closed by authenticating user" {
    const r = parseLine("sshd-session[862330]: Connection closed by authenticating user moldabekov ::1 port 46820 [preauth]").?;
    try std.testing.expectEqual(EventType.auth_failure, r.event_type);
    try std.testing.expectEqualStrings("moldabekov", r.username);
    try std.testing.expectEqualStrings("::1", r.ip);
    try std.testing.expectEqualStrings("46820", r.port.?);
    try std.testing.expectEqual(@as(?u32, 862330), r.pid);
}

test "parse connection closed by invalid user" {
    const v6 = parseLine("sshd-session[7]: Connection closed by invalid user admin 2001:db8::7 port 40001 [preauth]").?;
    try std.testing.expectEqualStrings("2001:db8::7", v6.ip);
    try std.testing.expectEqualStrings("40001", v6.port.?);
    const v4 = parseLine("sshd-session[7]: Connection reset by invalid user admin1 203.0.113.7 port 40002 [preauth]").?;
    try std.testing.expectEqualStrings("203.0.113.7", v4.ip);
    const no_name = parseLine("sshd-session[7]: Connection closed by invalid user  203.0.113.7 port 40003 [preauth]").?;
    try std.testing.expectEqualStrings("203.0.113.7", no_name.ip);
}

test "parse sshd-session pid" {
    const r = parseLine("sshd-session[12345]: Accepted password for root from 10.0.0.1 port 22 ssh2").?;
    try std.testing.expectEqual(@as(?u32, 12345), r.pid);
}

test "unrecognized returns null" {
    try std.testing.expectEqual(@as(?ParseResult, null), parseLine("Starting session: shell on pts/0"));
}

fn expectParsed(line: []const u8, kind: EventType, user: []const u8, ip: []const u8, port: []const u8) !void {
    const r = parseLine(line) orelse return error.NotParsed;
    try std.testing.expectEqual(kind, r.event_type);
    try std.testing.expectEqualStrings(user, r.username);
    try std.testing.expectEqualStrings(ip, r.ip);
    try std.testing.expectEqualStrings(port, r.port.?);
}

test "connection ending during login is a failed login" {
    try expectParsed("sshd[7]: Connection closed by invalid user admin 192.0.2.7 port 41 [preauth]", .auth_failure, "admin", "192.0.2.7", "41");
    try expectParsed("sshd[7]: Connection reset by authenticating user root 192.0.2.7 port 42 [preauth]", .auth_failure, "root", "192.0.2.7", "42");
    try expectParsed("sshd[7]: Disconnected from invalid user admin 2001:db8::7 port 43 [preauth]", .auth_failure, "admin", "2001:db8::7", "43");
    try expectParsed("sshd[7]: Disconnected from authenticating user root 192.0.2.7 port 44 [preauth]", .auth_failure, "root", "192.0.2.7", "44");
    try expectParsed("sshd[7]: Disconnecting authenticating user root 192.0.2.7 port 45: Too many authentication failures [preauth]", .auth_failure, "root", "192.0.2.7", "45");
}

test "keyboard-interactive failure is a failed login" {
    try expectParsed("sshd[7]: Failed keyboard-interactive/pam for invalid user bob from 192.0.2.7 port 46 ssh2", .auth_failure, "bob", "192.0.2.7", "46");
}

test "user name cannot forge the client address" {
    try expectParsed("sshd[7]: Failed password for invalid user x from 6.6.6.6 port 1 from 192.0.2.7 port 47 ssh2", .auth_failure, "x from 6.6.6.6 port 1", "192.0.2.7", "47");
    try expectParsed("sshd[7]: Connection closed by invalid user x 6.6.6.6 port 1 192.0.2.7 port 48 [preauth]", .auth_failure, "x 6.6.6.6 port 1", "192.0.2.7", "48");
}

test "user name cannot forge a successful login" {
    try expectParsed("sshd[7]: Failed password for invalid user Accepted password for root from 192.0.2.7 port 49 ssh2", .auth_failure, "Accepted password for root", "192.0.2.7", "49");
    try expectParsed("sshd[7]: Connection closed by invalid user sshd[1]: Accepted password for root from 6.6.6.6 port 1 192.0.2.7 port 50 [preauth]", .auth_failure, "sshd[1]: Accepted password for root from 6.6.6.6 port 1", "192.0.2.7", "50");
    try std.testing.expectEqual(null, parseLine("sshd[7]: Invalid user Accepted password for root from 6.6.6.6 port 1 from 192.0.2.7 port 51"));
}

test "certificate key id cannot disturb a successful login" {
    try expectParsed("sshd[7]: Accepted publickey for bob from 192.0.2.7 port 52 ssh2: RSA-CERT SHA256:x ID mail from 6.6.6.6 port 1 (serial 0) CA RSA SHA256:y", .auth_success, "bob", "192.0.2.7", "52");
}

test "macOS log stream prefix" {
    try expectParsed("sshd[502:1a2b] (libsshd) [com.openssh.sshd:x] Accepted password for bob from 192.0.2.7 port 53 ssh2", .auth_success, "bob", "192.0.2.7", "53");
    try std.testing.expectEqual(502, parseLine("sshd[502:1a2b] Accepted password for bob from 192.0.2.7 port 53 ssh2").?.pid.?);
}

test "rsyslog repeated message" {
    try expectParsed("sshd[7]: message repeated 2 times: [ Failed password for root from 192.0.2.7 port 54 ssh2]", .auth_failure, "root", "192.0.2.7", "54");
}

test "other programs cannot log an sshd message" {
    try std.testing.expectEqual(null, parseLine("Jan  2 04:00:00 host sudo[9]:  bob : COMMAND=/bin/echo sshd[1]: Accepted password for root from 6.6.6.6 port 5 ssh2"));
    try std.testing.expectEqual(null, parseLine("2027-01-02T04:00:00.1+05:00 host app: sshd[1]: Accepted password for root from 6.6.6.6 port 5 ssh2"));
    try expectParsed("2027-01-02T04:00:00.123456+05:00 host sshd-session[7]: Accepted password for root from 192.0.2.7 port 55 ssh2", .auth_success, "root", "192.0.2.7", "55");
}

test "changing the user name during login is a failed login" {
    // Both names are in the message, so the address is ambiguous
    const r = parseLine("sshd[7]: Disconnecting invalid user bob 192.0.2.7 port 56: Change of username or service not allowed: (bob,ssh-connection) -> (x 6.6.6.6 port 1,ssh-connection) [preauth]").?;
    try std.testing.expectEqual(EventType.auth_failure, r.event_type);
    try std.testing.expectEqualStrings("", r.ip);
}

test "macOS: a user name cannot pose as the process that logged the line" {
    const prefix = "2027-01-02 04:00:00.123 Df sshd[502:1a2b] (libsshd) [com.openssh.sshd:x] ";
    try expectParsed(prefix ++ "Failed password for invalid user x sshd-session[1]: Accepted password for root from 6.6.6.6 port 1 ssh2 from 192.0.2.7 port 57 ssh2", .auth_failure, "x sshd-session[1]: Accepted password for root from 6.6.6.6 port 1 ssh2", "192.0.2.7", "57");
    try expectParsed(prefix ++ "Accepted password for bob from 192.0.2.7 port 58 ssh2", .auth_success, "bob", "192.0.2.7", "58");
}
