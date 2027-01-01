#!/bin/sh
# DEB: $1 = "configure", $2 = previously installed version (empty if none)
# RPM: $1 = number of installed versions (1 = first install, 2 = upgrade)
set -e

# Not booted with systemd (container, chroot, image build): nothing to reload
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload

case "$1" in
    configure)
        [ -n "$2" ] || exit 0
        if dpkg --compare-versions "$2" le 0.6.1; then
            echo "NOTE: ssh-watcher packages up to 0.6.1 stop and disable the service when upgraded."
            echo "      If you were using it, turn it back on: systemctl enable --now ssh-watcher"
            exit 0
        fi
        ;;
    2) ;;
    *) exit 0 ;;
esac

# Upgrade: switch a running service to the new binary, leave a stopped one alone
systemctl try-restart ssh-watcher ||
    echo "ssh-watcher: could not restart the service after the upgrade" >&2
