#!/bin/sh
# Also runs during upgrades, which must not touch the service.
# DEB: $1 = "remove" or "upgrade"; RPM: $1 = versions left (0 = uninstall)
case "$1" in
    remove|0) ;;
    *) exit 0 ;;
esac

systemctl stop ssh-watcher 2>/dev/null || true
systemctl disable ssh-watcher 2>/dev/null || true
