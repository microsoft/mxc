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

if ! command -v bwrap >/dev/null || ! command -v lxc-ls >/dev/null ||
    ! command -v slirp4netns >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends --no-upgrade --no-remove \
        bubblewrap lxc slirp4netns util-linux
fi

for scenario in neither bubblewrap lxc both missing-proxy-tools failed-lxc-probe; do
    fixture_directory=$(mktemp -d /tmp/mxc-platform-support.XXXXXXXX)
    trap 'rmdir -- "$fixture_directory"' EXIT
    unshare --mount --propagation private bash -s -- "$scenario" "$fixture_directory" "$@" <<'SCENARIO'
set -euo pipefail
scenario=$1
fixture_directory=$2
shift 2
mount -t tmpfs -o mode=0700 mxc-platform-support "$fixture_directory"
case "$scenario" in
    neither) hidden=(bwrap lxc-ls slirp4netns) ;;
    bubblewrap) hidden=(lxc-ls) ;;
    lxc) hidden=(bwrap slirp4netns) ;;
    both) hidden=() ;;
    missing-proxy-tools) hidden=(lxc-ls slirp4netns) ;;
    failed-lxc-probe) hidden=(bwrap slirp4netns) ;;
esac
declare -A overlays=()
overlay_index=0
for tool in "${hidden[@]}"; do
    executable=$(command -v "$tool")
    directory=$(readlink -f -- "$(dirname -- "$executable")")
    if [[ -z "${overlays[$directory]:-}" ]]; then
        overlay="$fixture_directory/$overlay_index"
        overlay_index=$((overlay_index + 1))
        mkdir -p "$overlay/upper" "$overlay/work"
        mount -t overlay -o \
            "lowerdir=$directory,upperdir=$overlay/upper,workdir=$overlay/work" \
            overlay "$directory"
        overlays[$directory]=1
    fi
    # Unlink only in the private overlay, preserving genuine ENOENT on exec.
    rm -- "$executable"
done
if [[ "$scenario" == failed-lxc-probe ]]; then
    mount --bind /dev/null "$(command -v lxc-ls)"
fi
export MXC_PLATFORM_SUPPORT_TEST_SCENARIO="$scenario"
echo "Testing platform support: $scenario"
"$@"
SCENARIO
    rmdir -- "$fixture_directory"
    trap - EXIT
done
