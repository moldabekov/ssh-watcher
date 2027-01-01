#!/bin/sh
# RPM passes the number of versions that will be installed (2 = upgrade).
#
# Packages up to 0.6.1 stop and disable the service when an upgrade removes
# them, which RPM does after our postinstall. Remember the state here so that
# rpm-posttrans.sh can restore it. DEB runs the old package's script before
# this one, so there is nothing left to remember; see postinstall.sh.
[ "$1" = 2 ] || exit 0

state=""
systemctl is-enabled --quiet ssh-watcher 2>/dev/null && state="$state enabled"
systemctl is-active --quiet ssh-watcher 2>/dev/null && state="$state active"
echo "$state" > /run/ssh-watcher.upgrade || true
