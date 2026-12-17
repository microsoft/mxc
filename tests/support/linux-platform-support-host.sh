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

for scenario in neither bubblewrap lxc both missing-proxy-tools; do
    unshare --mount --propagation private bash -s -- "$scenario" "$@" <<'SCENARIO'
set -euo pipefail
scenario=$1
shift
case "$scenario" in
    neither) hidden=(bwrap lxc-ls slirp4netns) ;;
    bubblewrap) hidden=(lxc-ls) ;;
    lxc) hidden=(bwrap slirp4netns) ;;
    both) hidden=() ;;
    missing-proxy-tools) hidden=(lxc-ls slirp4netns) ;;
esac
for tool in "${hidden[@]}"; do
    mount --bind /dev/null "$(command -v "$tool")"
done
export MXC_PLATFORM_SUPPORT_TEST_SCENARIO="$scenario"
echo "Testing platform support: $scenario"
"$@"
SCENARIO
done
