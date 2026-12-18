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
        lxc lxc-templates slirp4netns uidmap util-linux &&
        start_lxc
}

cleanup()
{
    local status=$?
    trap - EXIT
    if [[ -n "${diagnostic_bin:-}" ]]; then
        if ! rm -f -- "$diagnostic_bin/lxc-start" || ! rmdir -- "$diagnostic_bin"; then
            echo "Failed to remove the LXC diagnostic wrapper in $diagnostic_bin." >&2
            if (( status == 0 )); then
                status=1
            fi
        fi
    fi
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

diagnostic_helper="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lxc-start-diagnostics.sh"
diagnostic_bin="$(mktemp -d)"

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
    if [[ "$scenario" == lxc || "$scenario" == both ]]; then
        real_lxc_start="$(command -v lxc-start)"
        printf '#!/usr/bin/env bash\nexec bash %q %q "$@"\n' \
            "$diagnostic_helper" "$real_lxc_start" > "$diagnostic_bin/lxc-start"
        chmod +x "$diagnostic_bin/lxc-start"
        env "PATH=$diagnostic_bin:$PATH" "$@"
    else
        "$@"
    fi
done
