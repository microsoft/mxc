#!/usr/bin/env bash
set -euo pipefail

if [[ "${MXC_PLATFORM_SUPPORT_HOST_TESTS:-}" != 1 || "$(uname -s)" != Linux ]]; then
    echo "SKIP: Linux platform-support tests require MXC_PLATFORM_SUPPORT_HOST_TESTS=1 on Linux."
    exit 0
fi

if (( $# == 0 )); then
    echo "A test command is required before changing the host." >&2
    exit 2
fi

if (( EUID != 0 )); then
    exec sudo -n --preserve-env=MXC_PLATFORM_SUPPORT_HOST_TESTS,HOME,CARGO_HOME,RUSTUP_HOME,CARGO_TARGET_DIR \
        env "PATH=$PATH" "LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-}" bash "$0" "$@"
fi

export DEBIAN_FRONTEND=noninteractive
lxc_permissions=

save_lxc_storage_permissions()
{
    if [[ -z "${lxc_permissions:-}" && -d /var/lib/lxc ]]; then
        local permissions
        permissions="$(getfacl --absolute-names --numeric /var/lib/lxc)" || return
        lxc_permissions="$(mktemp)" || return
        printf '%s\n' "$permissions" > "$lxc_permissions"
    fi
}

start_lxc()
{
    # Mapped root needs search access to reach the container rootfs.
    save_lxc_storage_permissions &&
        chmod o+x /var/lib/lxc &&
        apparmor_parser -rT /etc/apparmor.d/lxc-containers &&
        systemctl daemon-reload &&
        systemctl restart lxc-net &&
        systemctl is-active --quiet lxc-net
}

install_all_backends()
{
    apt-get install -y --no-install-recommends \
        apparmor bridge-utils bubblewrap debootstrap dnsmasq-base iproute2 iptables \
        lxc lxc-templates slirp4netns uidmap util-linux &&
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
    if [[ -n "${lxc_permissions:-}" ]]; then
        if ! setfacl --restore="$lxc_permissions"; then
            echo "Failed to restore LXC storage permissions; backup: $lxc_permissions" >&2
            if (( status == 0 )); then
                status=1
            fi
        elif ! rm -- "$lxc_permissions"; then
            echo "Failed to remove the LXC storage permissions backup: $lxc_permissions" >&2
            if (( status == 0 )); then
                status=1
            fi
        fi
    fi
    exit "$status"
}

trap cleanup EXIT
apt-get update

apt-get install -y --no-install-recommends acl
save_lxc_storage_permissions

# Register cached package files with apt before testing their removal.
install_all_backends

for scenario in neither bubblewrap lxc both missing-proxy-tools; do
    apt-get remove -y bubblewrap lxc '?exact-name(lxc-utils)' lxc-templates slirp4netns

    case "$scenario" in
        neither)
            ;;
        bubblewrap)
            apt-get install -y --no-install-recommends bubblewrap slirp4netns
            ;;
        lxc)
            apt-get install -y --no-install-recommends lxc lxc-templates
            ;;
        both)
            apt-get install -y --no-install-recommends bubblewrap slirp4netns lxc lxc-templates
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
