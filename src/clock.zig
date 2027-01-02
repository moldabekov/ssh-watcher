const std = @import("std");

/// Nanoseconds on a clock that is never set back or forward (time since boot,
/// without suspend). For measuring durations; not a date.
pub fn monotonic() u64 {
    // Fails only if the clock does not exist, which no supported OS allows
    const ts = std.posix.clock_gettime(.MONOTONIC) catch return 0;
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}
