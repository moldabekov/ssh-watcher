#!/bin/sh
# Last step of an RPM transaction: restore what preinstall.sh recorded.
STATE_FILE=/run/ssh-watcher.upgrade
[ -f "$STATE_FILE" ] || exit 0
state=$(cat "$STATE_FILE")
rm -f "$STATE_FILE"

case "$state" in *enabled*)
    systemctl is-enabled --quiet ssh-watcher 2>/dev/null ||
        systemctl enable ssh-watcher ||
        echo "ssh-watcher: could not re-enable the service after the upgrade" >&2
esac
case "$state" in *active*)
    systemctl is-active --quiet ssh-watcher ||
        systemctl start ssh-watcher ||
        echo "ssh-watcher: could not start the service after the upgrade" >&2
esac
exit 0
