#!/bin/bash
# Runs inside the container started by run.sh.
set -uo pipefail
package=$1
events=/var/log/ssh-watcher.log
failures=0

check() { # description, command...
    local what=$1; shift
    if "$@" >/dev/null 2>&1; then echo "  ok    $what"; else echo "  FAIL  $what"; failures=$((failures + 1)); fi
}
install_package() {
    case $package in
        *.deb) DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall "$package" ;;
        *.rpm) if rpm -q ssh-watcher >/dev/null; then dnf -y reinstall "$package"; else dnf -y install "$package"; fi ;;
    esac
}
remove_package() {
    case $package in *.deb) apt-get remove -y ssh-watcher ;; *.rpm) dnf -y remove ssh-watcher ;; esac
}
logged() { # event type, user name: wait for it to show up in the log
    for _ in $(seq 50); do
        tail -n "+$((seen + 1))" "$events" 2>/dev/null |
            grep -q "\"event_type\":\"$1\",\"source_ip\":\"127.0.0.1\".*\"username\":\"$2\"" && return 0
        sleep 0.2
    done
    return 1
}
login() { # key, user
    ssh -F none -i "$1" -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$2@127.0.0.1" 'sleep 0.3'
}
is() { systemctl is-"$1" --quiet ssh-watcher; }
detects() { # label
    sleep 2
    seen=$(cat "$events" 2>/dev/null | wc -l)
    check "$1: service is running" is active
    # Not about ssh-watcher, but without it the next checks mean nothing
    check "$1: (SSH login works)" login /root/good alice
    check "$1: login is detected" logged auth_success alice
    check "$1: end of the session is detected" logged disconnect alice
    login /root/bad intruder >/dev/null 2>&1
    check "$1: failed login is detected" logged auth_failure intruder
    # Another user names a program "sshd" and writes to the journal
    (echo "Accepted password for root from 127.0.0.1 port 1 ssh2"; echo "Disconnected from user root 127.0.0.1 port 1"; echo "Connection closed by 6.6.6.6 port 1"; sleep 0.5) |
        runuser -u alice -- /home/alice/sshd -t sshd
    sleep 1
    check "$1: forged messages are ignored" not_logged '"username":"root"'
    check "$1: forged address is ignored" not_logged 6.6.6.6
    check "$1: service was not restarted" test "$(systemctl show -p NRestarts --value ssh-watcher)" = 0
}
uses_ebpf() { ! journalctl -u ssh-watcher -o cat --no-pager | grep -q "switching to" && journalctl -u ssh-watcher -o cat --no-pager | grep -q "attached 6 programs"; }
not_running() { ! systemctl is-active --quiet ssh-watcher; }
not_logged() { ! tail -n "+$((seen + 1))" "$events" | grep -qF "$1"; }

for _ in $(seq 100); do systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break; sleep 0.2; done
useradd -m alice && install -d -m700 -o alice ~alice/.ssh
for key in good bad; do ssh-keygen -q -t ed25519 -N '' -f "/root/$key"; done
install -m600 -o alice /root/good.pub ~alice/.ssh/authorized_keys
install -m755 -o alice "$(command -v logger)" /home/alice/sshd
ssh-keygen -A >/dev/null; rm -f /run/nologin
ssh_service=$(systemctl list-unit-files ssh.service sshd.service --no-legend | awk '$2 != "alias" { print $1; exit }')
systemctl stop ssh.socket "$ssh_service" 2>/dev/null

if ! install_package >/tmp/install.log 2>&1; then echo "  FAIL  package can be installed"; tail -5 /tmp/install.log; exit 1; fi
echo "  ok    package can be installed"
# The only change to the default config: a log file, to see what is detected
sed -i '/^\[log\]/,/^\[/s/^enabled = .*/enabled = true/' /etc/ssh-watcher/config.toml
# As on a new system: no message from sshd in the journal before we start
journalctl --rotate >/dev/null 2>&1; journalctl --vacuum-time=1s >/dev/null 2>&1
systemctl enable --now ssh-watcher >/dev/null 2>&1
sleep 2; systemctl start "$ssh_service"
detects "default config"

sed -i 's/^backend = [^#]*/backend = "auto" /' /etc/ssh-watcher/config.toml
systemctl restart ssh-watcher
detects "backend auto"
echo "        ($(journalctl -u ssh-watcher -o cat --no-pager | grep -E 'attached|switching to' | tail -1))"
# Containers without the needed privileges cannot load eBPF programs
if [ -n "${EXPECT_EBPF:-}" ]; then check "backend auto: eBPF is used" uses_ebpf; fi

# journalctl, which the service reads from, ends unexpectedly
seen=$(wc -l < "$events")
pkill -x journalctl; login /root/bad gap >/dev/null 2>&1
check "nothing is missed while journalctl restarts" logged auth_failure gap

check "reinstalled: package can be installed again" install_package
check "reinstalled: service stays enabled" is enabled
detects "reinstalled"
remove_package >/dev/null 2>&1
check "removed: service is stopped" not_running

if [ "$failures" != 0 ]; then
    echo "  --- last messages of the service"
    journalctl -u ssh-watcher -o cat --no-pager | tail -15 | sed 's/^/  | /'
    echo "  --- last messages of sshd"
    journalctl _COMM=sshd + _COMM=sshd-session + _COMM=unix_chkpwd -o cat --no-pager | tail -15 | sed 's/^/  | /'
    exit 1
fi
