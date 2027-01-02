const std = @import("std");
const SSHEvent = @import("../event.zig").SSHEvent;

/// Clients that logged in on their current connection. With eBPF a login can be
/// noticed twice, when the user's shell starts and in sshd's log, and must be
/// reported once. Used from both threads.
pub const Logins = struct {
    lock: std.Thread.Mutex = .{},
    clients: [512]?Client = @splat(null),
    next: usize = 0,

    const Client = struct { ip: [16]u8, port: u16 };

    /// Returns false if this login is known already.
    pub fn add(self: *Logins, ev: *const SSHEvent) bool {
        if (!ev.hasSourceIP()) return true; // cannot be told apart from others
        self.lock.lock();
        defer self.lock.unlock();
        if (self.find(ev) != null) return false;
        self.clients[self.next % self.clients.len] = .{ .ip = ev.source_ip, .port = ev.source_port };
        self.next +%= 1;
        return true;
    }

    pub fn contains(self: *Logins, ev: *const SSHEvent) bool {
        self.lock.lock();
        defer self.lock.unlock();
        return self.find(ev) != null;
    }

    /// Call when a client connects: it may reuse the port of an earlier one.
    pub fn forget(self: *Logins, ev: *const SSHEvent) void {
        self.lock.lock();
        defer self.lock.unlock();
        if (self.find(ev)) |i| self.clients[i] = null;
    }

    fn find(self: *const Logins, ev: *const SSHEvent) ?usize {
        const wanted = Client{ .ip = ev.source_ip, .port = ev.source_port };
        for (self.clients, 0..) |client, i| {
            if (client) |known| if (std.meta.eql(known, wanted)) return i;
        }
        return null;
    }
};

test "a login is reported once per connection" {
    var logins = Logins{};
    var ev = SSHEvent{ .source_port = 41 };
    ev.setIPv4(192, 0, 2, 7);
    try std.testing.expect(logins.add(&ev));
    try std.testing.expect(!logins.add(&ev));
    try std.testing.expect(logins.contains(&ev));
    logins.forget(&ev);
    try std.testing.expect(logins.add(&ev));
}

test "logins without an address are never merged" {
    var logins = Logins{};
    const ev = SSHEvent{};
    try std.testing.expect(logins.add(&ev));
    try std.testing.expect(logins.add(&ev));
}
