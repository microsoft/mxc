#!/usr/bin/env bash
set -euo pipefail

if [[ "$1" == true ]]; then
    sudo -n apt-get install -y --no-install-recommends \
        apparmor bridge-utils debootstrap dnsmasq-base iproute2 iptables \
        lxc lxc-templates uidmap util-linux
else
    sudo -n apt-get remove -y lxc '?exact-name(lxc-utils)' lxc-templates
fi

if [[ "$2" == true ]]; then
    sudo -n apt-get install -y --no-install-recommends bubblewrap
else
    sudo -n apt-get remove -y bubblewrap
fi

if [[ "$3" == true ]]; then
    sudo -n apt-get install -y --no-install-recommends slirp4netns
else
    sudo -n apt-get remove -y slirp4netns
fi
