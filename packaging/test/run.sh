#!/bin/bash
# Test a built package the way a user meets it: install it on a distribution,
# keep the default config, start the service and log in with real SSH.
#
#   packaging/test/run.sh <image> <package.deb|package.rpm>
#   e.g. packaging/test/run.sh debian:12 ssh-watcher_0.6.4_amd64.deb
#
# Needs podman or docker (set ENGINE to choose). The container runs systemd.
# EXPECT_EBPF=1 fails the test if the eBPF backend cannot be used.
set -euo pipefail

image=$1
package=$(readlink -f "$2")
here=$(dirname "$(readlink -f "$0")")
engine=${ENGINE:-$(command -v podman || command -v docker)}

case $package in
    *.deb) setup='apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y systemd systemd-sysv openssh-server openssh-client procps >/dev/null' ;;
    *.rpm) setup='dnf -q -y install systemd openssh-server openssh-clients util-linux procps-ng gawk' ;;
    *) echo "unknown package type: $package" >&2; exit 2 ;;
esac

tag=ssh-watcher-test-$(echo "$image" | tr -c 'a-z0-9\n' '-')
log=$(mktemp)
# pam_loginuid cannot work in a container and would refuse every login
"$engine" build -t "$tag" - >"$log" 2>&1 <<EOF || { cat "$log"; exit 1; }
FROM $image
RUN $setup && sed -i '/pam_loginuid/d' /etc/pam.d/sshd
CMD ["/sbin/init"]
EOF

container=$("$engine" run -d --privileged --tmpfs /run --tmpfs /tmp "$tag")
trap '"$engine" rm -f "$container" >/dev/null 2>&1; rm -f "$log"' EXIT
"$engine" cp "$package" "$container:/root/"
"$engine" cp "$here/inside.sh" "$container:/root/inside.sh"
echo "== $image, $(basename "$package")"
"$engine" exec -e EXPECT_EBPF="${EXPECT_EBPF:-}" "$container" bash /root/inside.sh "/root/$(basename "$package")"
