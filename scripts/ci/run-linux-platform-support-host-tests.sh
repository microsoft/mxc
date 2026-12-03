#!/usr/bin/env bash
set -euo pipefail

if [[ "${GITHUB_ACTIONS:-}" != true && "${TF_BUILD:-}" != True ]] || (( EUID != 0 )); then
    echo "SKIP: Linux platform-support tests change the host and require root in CI."
    exit 0
fi

if (( $# == 0 )); then
    echo "A test command is required before changing the host." >&2
    exit 2
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update

# Register cached runtime files with apt before testing their removal.
apt-get install -y --no-install-recommends \
    apparmor bridge-utils bubblewrap debootstrap dnsmasq-base iproute2 iptables \
    lxc lxc-utils lxc-templates slirp4netns uidmap util-linux

for backends in '' bubblewrap lxc bubblewrap,lxc; do
    apt-get remove -y bubblewrap lxc lxc-utils lxc-templates

    case "$backends" in
        bubblewrap)
            apt-get install -y --no-install-recommends bubblewrap
            ;;
        lxc)
            apt-get install -y --no-install-recommends lxc lxc-utils lxc-templates
            ;;
        bubblewrap,lxc)
            apt-get install -y --no-install-recommends bubblewrap lxc lxc-utils lxc-templates
            ;;
    esac

    if [[ "$backends" == lxc || "$backends" == bubblewrap,lxc ]]; then

        # Load the LXC profiles and restart its container bridge service.
        apparmor_parser -rT /etc/apparmor.d/lxc-containers
        systemctl daemon-reload
        systemctl restart lxc-net
        systemctl is-active --quiet lxc-net
    fi

    export MXC_PLATFORM_SUPPORT_TEST_BACKENDS="$backends"
    echo "Testing platform support with backends: ${backends:-none}"
    "$@"
done
