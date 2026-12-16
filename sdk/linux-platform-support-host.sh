#!/usr/bin/env bash
set -euo pipefail

if [[ "${ENABLE_HOST_CHANGING_TESTS:-}" != 1 || "$(uname -s)" != Linux ]]; then
    echo "SKIP: Linux platform-support tests require ENABLE_HOST_CHANGING_TESTS=1 on Linux."
    exit 0
fi

if (( $# != 3 )); then
    echo "Usage: $0 <install-lxc> <install-bubblewrap> <install-bwrap-proxy> (true/false)" >&2
    exit 2
fi

if (( EUID != 0 )); then
    exec sudo -n --preserve-env=ENABLE_HOST_CHANGING_TESTS bash "$0" "$@"
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update

if [[ "$1" == true ]]; then
    apt-get install -y --no-install-recommends \
        apparmor bridge-utils debootstrap dnsmasq-base iproute2 iptables \
        lxc lxc-templates uidmap util-linux

    # Reload LXC's AppArmor profile and restart its network service.
    apparmor_parser -rT /etc/apparmor.d/lxc-containers
    systemctl daemon-reload
    systemctl restart lxc-net
    systemctl is-active --quiet lxc-net
else
    apt-get remove -y lxc '?exact-name(lxc-utils)' lxc-templates
fi

if [[ "$2" == true ]]; then
    apt-get install -y --no-install-recommends bubblewrap
else
    apt-get remove -y bubblewrap
fi

if [[ "$3" == true ]]; then
    apt-get install -y --no-install-recommends slirp4netns
else
    apt-get remove -y slirp4netns
fi
