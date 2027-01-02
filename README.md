<p align="center">
  <img src="logo.png" alt="ssh-watcher" width="200">
</p>

# ssh-watcher

![GitHub Release](https://img.shields.io/github/v/release/moldabekov/ssh-watcher)
[![Release](https://github.com/moldabekov/ssh-watcher/actions/workflows/release.yml/badge.svg?branch=master)](https://github.com/moldabekov/ssh-watcher/actions/workflows/release.yml)
![GitHub License](https://img.shields.io/github/license/moldabekov/ssh-watcher)
![GitHub repo size](https://img.shields.io/github/repo-size/moldabekov/ssh-watcher)

A Linux and macOS daemon that monitors incoming SSH connections and alerts you through desktop notifications, log files, and webhooks. Written in Zig with an eBPF-first detection approach on Linux and an `os_log`-stream approach on macOS.

## Features

- **7 detection backends** with automatic per-OS selection:
  - **Linux: eBPF** (preferred) – kernel tracepoints, zero sshd configuration, lowest overhead
  - **Linux: systemd journal** – parses sshd log entries in real time
  - **Linux: log file tailing** – inotify-based watching of `/var/log/secure` or `/var/log/auth.log`
  - **Linux: utmp** – polls login session records
  - **macOS: log stream** (preferred) – subscribes to `os_log`-native sshd messages via the `log` command
  - **macOS: OpenBSM audit** – `/dev/auditpipe` consumer (stub; full impl pending API verification)
  - **macOS: utmpx** – polls the BSD utmpx database (deprecated on macOS 10.9+ but kept as fallback)
- **3 notification sinks**, each in its own thread:
  - **Desktop notifications** – D-Bus with fork+setuid for root-to-user delivery on Linux; `osascript display notification` on macOS
  - **JSON log file** – one event per line, includes detection backend, `jq`-friendly
  - **Webhooks** – HTTP POST to Slack, Discord, Telegram, or any endpoint with retry
- **Human-readable notification titles** – "SSH: Authentication Successful", "SSH: Connection Disconnected"
- **Layered TOML config** – system-wide defaults + per-user overrides
- **Configurable events** – choose which events to notify on (connection, auth success/failure, disconnect)
- **Configurable urgency** – set notification urgency per event type
- **Notification templates** – customize title and body with `{event_type}`, `{username}`, `{source_ip}`, etc.
- **Service integration** – systemd `sd_notify` readiness (Linux), `SIGHUP` config reload, `SIGUSR1` status dump (both OSes)

## Download

Pre-built binaries and packages from [GitHub Releases](https://github.com/moldabekov/ssh-watcher/releases):

| Asset | Type | Runtime deps |
|-------|------|-------------|
| `ssh-watcher-static_VERSION_amd64.deb` | Debian/Ubuntu package | None (static) |
| `ssh-watcher-static-VERSION-1.x86_64.rpm` | Fedora/RHEL package | None (static) |
| `ssh-watcher_VERSION_amd64.deb` | Debian 12+, Ubuntu 24.04+ package | libbpf1 |
| `ssh-watcher-VERSION-1.x86_64.rpm` | Fedora/RHEL package | libbpf |
| `ssh-watcher-x86_64-linux-static` | Static binary (musl) | None |
| `ssh-watcher-x86_64-linux` | Dynamic binary (glibc) | libbpf |
| `ssh-watcher-x86_64-macos` | Intel macOS binary (ad-hoc signed) | macOS 11+ |
| `ssh-watcher-aarch64-macos` | Apple Silicon macOS binary (ad-hoc signed) | macOS 11+ |

## Requirements

### Build (Linux)

- Zig 0.15.2+
- clang (for BPF compilation)
- libbpf-devel
- bpftool (for generating `vmlinux.h`, optional – pre-compiled BPF object included)
- upx (for `zig build release` / `zig build release-static` – binary compression)

### Build (macOS)

- Zig 0.15.2+
- Xcode Command Line Tools (provides `libbsm` for the OpenBSM backend and the macOS SDK headers for `utmpx.h`)
- No BPF toolchain required – macOS targets skip the BPF compile step

### Runtime (Linux)

- Linux kernel 5.8+ with BTF (`/sys/kernel/btf/vmlinux`) for eBPF backend
- systemd for journal backend
- `/var/log/secure` or `/var/log/auth.log` for logfile backend

### Runtime (macOS)

- macOS 11+ (log stream, OpenBSM, utmpx)
- Root privileges (required for `log stream --process sshd` and `/dev/auditpipe`)
- A logged-in user session for `osascript` desktop notifications (LaunchDaemons have no session by default)

## Building

```bash
# Generate BTF header (one time, optional – pre-compiled .bpf.o is included)
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

# Dev build
zig build

# Run tests
zig build test

# Test a built package the way a user meets it (needs podman or docker)
packaging/test/run.sh debian:12 ssh-watcher_VERSION_amd64.deb

# Production build (ReleaseSmall + LTO + strip + UPX)
zig build release

# Fully static musl build (needs musl sysroot with static libs)
zig build release-static -Dmusl-sysroot=/path/to/sysroot

# macOS release (both x86_64 and aarch64 in one invocation, no UPX)
zig build release-macos
```

## Installation

### From packages

```bash
# Debian/Ubuntu
sudo dpkg -i ssh-watcher_*_amd64.deb
sudo systemctl enable --now ssh-watcher

# Fedora/RHEL
sudo rpm -i ssh-watcher-*.x86_64.rpm
sudo systemctl enable --now ssh-watcher
```

### From source (Linux)

```bash
zig build
sudo ./install.sh
sudo systemctl enable --now ssh-watcher
```

### From source (macOS)

```bash
zig build release-macos
sudo ./install.sh
sudo launchctl bootstrap system /Library/LaunchDaemons/com.moldabekov.ssh-watcher.plist
```

`install.sh` detects `uname -s` and picks per-platform targets:

- **Linux**: binary to `$PREFIX/bin`, config to `$SYSCONFDIR/ssh-watcher`, systemd unit to `$SYSTEMDDIR`; reloads systemd if live.
- **macOS**: binary to `$BINDIR` (default `/usr/local/bin`), config to `$SYSCONFDIR/ssh-watcher`, launchd plist to `/Library/LaunchDaemons` with `ProgramArguments` rewritten to match the actual `$BINDIR`; ad-hoc codesigns the binary (mandatory on Apple Silicon — unsigned Mach-O binaries are killed by the kernel at exec time).

If you downloaded the binary with Safari rather than `curl`, remove the quarantine attribute before running:

```bash
xattr -d com.apple.quarantine ssh-watcher-aarch64-macos
```

`curl` downloads are not tagged with `com.apple.quarantine`, so CI-built artifacts pulled via `curl` / `gh release download` need no xattr cleanup.

### macOS security notes

- **SIP (System Integrity Protection)** does not block `log stream` or `utmpx`, but accessing `/dev/auditpipe` requires root and SIP-permitted entitlements (the OpenBSM backend ships as a stub for this reason).
- **LaunchDaemon vs user session** — a LaunchDaemon running as root lives in the system domain with no bootstrap user session. `osascript display notification` ends up with no `UIServer` to talk to, so the macOS desktop sink is **expected to be silent in the default LaunchDaemon configuration**. Reliable desktop notifications require a separate LaunchAgent installation per-user (not yet shipped) or routing the call through `launchctl asuser $(stat -f %u /dev/console) osascript ...`. Log and webhook sinks work normally.
- **Gatekeeper** — binaries built by the release workflow are ad-hoc signed (`codesign --sign -`). This avoids the "cannot be opened because the developer cannot be verified" warning on first run. Full notarization is out of scope.

## Configuration

System-wide config at `/etc/ssh-watcher/config.toml`, per-user overrides at `~/.config/ssh-watcher/config.toml`.

```toml
[detection]
# Linux values: "auto", "ebpf", "journal", "logfile", "utmp"
# macOS values: "auto", "logstream", "audit_bsm", "utmpx_bsd"
backend = "auto"
ssh_port = 22
auth_timeout_seconds = 30   # for logfile/journal/logstream/utmpx auth_failure inference

[events]
notify_on_connection = false
notify_on_auth_success = true
notify_on_auth_failure = true
notify_on_disconnect = false
group_auth_failures = true  # see "Failed logins" below

[desktop]
enabled = true
urgency_connection = "low"       # "low", "normal", "critical"
urgency_success = "normal"
urgency_failure = "critical"
urgency_disconnect = "low"
title_template = "SSH: {event_type}"
body_template = "{username}@{source_ip}:{source_port}"

[log]
enabled = false
path = "/var/log/ssh-watcher.log"

[webhook]
enabled = false

[[webhook.endpoints]]
url = "https://hooks.slack.com/services/..."
timeout_seconds = 5
max_retries = 3
payload_template = '{"text": "SSH {event_type}: {username} from {source_ip} on {hostname}"}'
```

### Webhooks

Every endpoint is served independently. An attempt is given up after `timeout_seconds` and repeated up to `max_retries` times with growing pauses. Successful logins are sent separately from everything else and retried for up to an hour, so that neither an outage nor a flood of other alerts can hide them.

Webhook URLs contain the secret needed to post, so ssh-watcher logs only their host name.

### Failed logins

Servers open to the internet see failed logins all day. To keep them from burying everything else, the first failed login of an address is alerted right away and the rest is summed up, e.g. "37 more failed logins from 203.0.113.7". Summaries come after 1 minute, then 2, 4 and so on up to an hour for as long as the attempts continue.

- `group_auth_failures = false` sends one alert per failed login.
- `notify_on_auth_failure = false` turns them off, in the log file as well.
- The log file always has every failed login, and successful logins are always alerted without delay.

### Template variables

`{event_type}`, `{username}`, `{source_ip}`, `{source_port}`, `{timestamp}`, `{session_id}`, `{pid}`, `{hostname}`, `{count}`

`{count}` is the number of failed logins in a summary, otherwise 1. In a summary, `{event_type}` reads "Authentication Failed (37 more)" and `{source_ip}` is the most active address. `{source_ip}` is an IPv4 or IPv6 address, or `0.0.0.0` if it is unknown. In `{source_ip}:{source_port}`, IPv6 addresses are bracketed: `[2001:db8::7]:54321`.

### Backend selection

In `auto` mode, the daemon probes backends in priority order and selects the best available. If a backend fails, the next one takes over. Platform-specific.

If you name a backend and it fails, or none is left, ssh-watcher exits with an error instead of running without detecting anything; systemd then restarts it.

**Linux:**

| Priority | Backend | Requirements |
|----------|---------|-------------|
| 1 | eBPF | Kernel 5.8+, BTF, `CAP_BPF` |
| 2 | journal | systemd |
| 3 | logfile | `/var/log/secure` or `/var/log/auth.log` |
| 4 | utmp | Always available (login events only) |

**macOS:**

| Priority | Backend | Requirements |
|----------|---------|-------------|
| 1 | logstream | `/usr/bin/log` (shipped with every macOS install) |
| 2 | audit_bsm | `/dev/auditpipe` + root + SIP-compatible (stub impl) |
| 3 | utmpx_bsd | Always available (deprecated on macOS 10.9+, may emit no events) |

## Usage

### Run directly

```bash
sudo ssh-watcher
```

### Systemd service (Linux)

```bash
sudo systemctl start ssh-watcher
sudo systemctl status ssh-watcher

# View logs
sudo journalctl -u ssh-watcher -f

# Reload config
sudo systemctl reload ssh-watcher

# Status dump
sudo kill -USR1 $(pidof ssh-watcher)
```

### launchd service (macOS)

macOS 10.10+ uses `launchctl bootstrap` / `bootout` / `kickstart`; the older `load` / `unload` commands still work but are deprecated.

```bash
# Load and start
sudo launchctl bootstrap system /Library/LaunchDaemons/com.moldabekov.ssh-watcher.plist

# Restart (e.g. after editing the config)
sudo launchctl kickstart -k system/com.moldabekov.ssh-watcher

# View logs
tail -f /var/log/ssh-watcher.out /var/log/ssh-watcher.err

# Reload config (without restart)
sudo launchctl kill HUP system/com.moldabekov.ssh-watcher

# Status dump
sudo launchctl kill USR1 system/com.moldabekov.ssh-watcher

# Stop and unload
sudo launchctl bootout system/com.moldabekov.ssh-watcher
```

### Signals

| Signal | Action |
|--------|--------|
| `SIGHUP` | Reload configuration |
| `SIGUSR1` | Dump status to stderr (backend, ring buffer, sessions) |
| `SIGTERM` / `SIGINT` | Graceful shutdown |

## Architecture

```
Detection thread ──writes──> Ring Buffer ──reads──> Desktop sink thread
                                         ──reads──> Log sink thread
                                         ──reads──> Webhook sink thread
```

Single-binary monolith. One detection backend writes `SSHEvent` structs into a broadcast ring buffer (1024 slots). Each notification sink runs in its own thread with an independent consumer cursor. A slow webhook never blocks desktop notifications.

### Desktop notifications

The daemon runs as root but delivers notifications to user desktop sessions:

1. **Same UID** – D-Bus direct connection (daemon running as user)
2. **Cross UID** – fork + setuid to target user, then D-Bus (daemon running as root)
3. **Fallback** – `notify-send` with privilege drop (only if fork fails)

dbus-broker on modern Fedora/systemd rejects cross-UID D-Bus connections, so the fork+setuid approach is necessary when running as root.

### eBPF backend

Six BPF programs compiled with CO-RE (Compile Once, Run Everywhere):

- `tp/sock/inet_sock_set_state` – TCP connection established on SSH port
- `kprobe/inet_getname`, `kprobe/inet6_getname` – sshd looking up its client's address, which ties the client to the sshd process
- `tp/sched/sched_process_fork` – sshd fork chain tracking for PID-to-connection correlation
- `tp/sched/sched_process_exec` – user shell spawned under sshd (auth success)
- `tp/sched/sched_process_exit` – sshd session process exit (disconnect); other sshd processes, such as `sshd -T` config checks and the listener, are ignored

A BPF LRU hash map (`conn_map`) propagates client IP/port through sshd's fork chain, enabling accurate per-session correlation even with concurrent connections.

The kernel cannot tell why a login failed, so failed logins are read from sshd's log (the journal, or else the log file), as are logins that start no program (`ssh -N`). These events carry `"backend":"journal"` or `"logfile"`.

eBPF sees every sshd on the machine, including those in containers. Their connections appear with the addresses used inside the container, often `127.0.0.1`.

The BPF ELF object is embedded in the binary via `@embedFile` – no external file needed at runtime.

### Journal / logfile backends

Parse sshd log messages with pattern matching:

- `Accepted <method> for <user> from <ip> port <port>`
- `Failed password|keyboard-interactive for [invalid user] <user> from <ip> port <port>`
- `Connection closed|reset by [authenticating|invalid user <user>] <ip> port <port>`
- `Disconnected from [authenticating|invalid] user <user> <ip> port <port>`

A connection that ends while a user is still authenticating counts as one failed login, unless a failed password was already reported for it.

For journal/logfile backends, connections with no auth event within `auth_timeout_seconds` are inferred as `auth_failure`.

## JSON log format

Each line is a JSON object:

```json
{"timestamp":1776193237140040708,"event_type":"auth_success","source_ip":"192.168.88.18","source_port":55406,"username":"moldabekov","pid":3842338,"session_id":3842338,"backend":"journal","hostname":"web-01"}
```

Parse with `jq`:

```bash
# All auth failures
cat /var/log/ssh-watcher.log | jq 'select(.event_type == "auth_failure")'

# Unique source IPs
cat /var/log/ssh-watcher.log | jq -r '.source_ip' | sort -u

# Events from a specific IP
cat /var/log/ssh-watcher.log | jq 'select(.source_ip == "10.0.0.1")'

# Events by backend
cat /var/log/ssh-watcher.log | jq 'select(.backend == "ebpf")'
```

## Project structure

```
ssh-watcher/
├── build.zig                  # Build script (dev, release, release-static, release-macos)
├── .github/workflows/
│   └── release.yml            # CI: static (Alpine/musl) + dynamic (Ubuntu/glibc) + macOS (universal)
├── bpf/                       # Linux-only
│   ├── ssh_monitor.bpf.c      # BPF tracepoints (C)
│   ├── ssh_monitor.h          # Shared event struct
│   ├── sshd_process.h         # Session process classifier (shared with unit tests)
│   └── vmlinux.h              # Generated kernel BTF header (gitignored)
├── src/
│   ├── main.zig               # Entry point, signal handling, main loop (comptime platform guards)
│   ├── event.zig              # SSHEvent struct, Backend enum (Linux + macOS values)
│   ├── ring_buffer.zig        # Broadcast ring buffer (lock-free, atomic)
│   ├── config.zig             # TOML parser, layered config
│   ├── template.zig           # Notification templates with display names
│   ├── session.zig            # Session correlation table
│   ├── child.zig              # Child processes with a time limit
│   ├── clock.zig              # Monotonic clock
│   ├── json.zig               # JSON string escaping
│   ├── detect/
│   │   ├── backend.zig        # Backend interface and platform-aware probing
│   │   ├── ip.zig             # Shared IPv4/IPv6 parser (used by both OS backends)
│   │   ├── supervisor.zig     # Runs the backend, switches to another if it fails
│   │   ├── patterns.zig       # sshd log parser (shared)
│   │   ├── follow.zig         # Reads the output of journalctl or macOS log as it grows
│   │   ├── log_events.zig     # Turns parsed log messages into events (shared)
│   │   ├── logins.zig         # Reports a login once when two sources see it
│   │   ├── linux/
│   │   │   ├── ebpf.zig       # eBPF backend (libbpf)
│   │   │   ├── auth_log.zig   # Login results for the eBPF backend, from sshd's log
│   │   │   ├── journal.zig    # systemd journal backend (journalctl)
│   │   │   ├── logfile.zig    # Log file tailing backend (inotify)
│   │   │   └── utmp.zig       # utmp polling backend (native struct)
│   │   └── macos/
│   │       ├── logstream.zig  # `log stream --process sshd` consumer
│   │       ├── audit_bsm.zig  # OpenBSM audit backend (stub, API pending)
│   │       └── utmpx.zig      # utmpx polling backend (@cImport utmpx.h)
│   └── notify/
│       ├── sink.zig           # Sink interface
│       ├── alerts.zig         # Groups failed logins, gives logins priority (shared)
│       ├── logwriter.zig      # JSON log writer (shared)
│       ├── webhook.zig        # Webhook POST with retry (shared)
│       ├── linux/
│       │   ├── dbus.zig       # Minimal D-Bus wire protocol client
│       │   └── desktop.zig    # Desktop notifications (D-Bus + fork+setuid)
│       └── macos/
│           └── desktop.zig    # osascript `display notification` wrapper
├── config/
│   ├── ssh-watcher.toml                   # Example config
│   ├── ssh-watcher.service                # Systemd unit (Linux)
│   └── com.moldabekov.ssh-watcher.plist   # LaunchDaemon plist (macOS)
├── packaging/
│   ├── preinstall.sh          # RPM upgrade: remember whether the service was on
│   ├── postinstall.sh         # DEB/RPM post-install (daemon-reload, restart on upgrade)
│   ├── preremove.sh           # DEB/RPM uninstall (stop + disable service)
│   ├── rpm-posttrans.sh       # RPM upgrade: restore the remembered state
│   └── test/run.sh            # Test a package on a distribution with real SSH logins
├── nfpm.yaml                  # DEB/RPM package definition
└── install.sh                 # Platform-aware install script (Linux + macOS)
```

## License

MIT
