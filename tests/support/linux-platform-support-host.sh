#!/usr/bin/env bash
set -euo pipefail

if [[ "${MXC_PLATFORM_SUPPORT_HOST_TESTS:-}" != 1 || "$(uname -s)" != Linux ]] || (( EUID != 0 )); then
    echo "SKIP: Linux platform-support tests require MXC_PLATFORM_SUPPORT_HOST_TESTS=1 and root on Linux."
    exit 0
fi

if (( $# == 0 )); then
    echo "A test command is required before changing the host." >&2
    exit 2
fi

export DEBIAN_FRONTEND=noninteractive

start_lxc()
{
    apparmor_parser -rT /etc/apparmor.d/lxc-containers &&
        systemctl daemon-reload &&
        systemctl restart lxc-net &&
        systemctl is-active --quiet lxc-net
}

install_all_backends()
{
    apt-get install -y --no-install-recommends \
        apparmor bridge-utils bubblewrap debootstrap dnsmasq-base iproute2 iptables \
        lxc lxc-utils lxc-templates slirp4netns uidmap util-linux &&
        start_lxc
}

cleanup()
{
    local status=$?
    trap - EXIT
    if ! install_all_backends; then
        echo "Failed to restore the installed Linux containment packages and LXC service." >&2
        if (( status == 0 )); then
            status=1
        fi
    fi
    exit "$status"
}

trap cleanup EXIT
apt-get update

# Register cached package files with apt before testing their removal.
install_all_backends

for scenario in neither bubblewrap lxc both missing-proxy-tools; do
    apt-get remove -y bubblewrap lxc lxc-utils lxc-templates slirp4netns

    case "$scenario" in
        neither)
            ;;
        bubblewrap)
            apt-get install -y --no-install-recommends bubblewrap slirp4netns
            ;;
        lxc)
            apt-get install -y --no-install-recommends lxc lxc-utils lxc-templates
            ;;
        both)
            apt-get install -y --no-install-recommends bubblewrap slirp4netns lxc lxc-utils lxc-templates
            ;;
        missing-proxy-tools)
            apt-get install -y --no-install-recommends bubblewrap
            ;;
    esac

    if [[ "$scenario" == lxc || "$scenario" == both ]]; then

        start_lxc
    fi

    export MXC_PLATFORM_SUPPORT_TEST_SCENARIO="$scenario"
    echo "Testing platform support: $scenario"
    "$@"
done
