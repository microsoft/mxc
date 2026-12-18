#!/usr/bin/env bash
set -euo pipefail

real_lxc_start="${1:?A real lxc-start executable is required}"
shift
arguments=("$@")
container_name=
lxc_path=
while (( $# > 0 )); do
    case "$1" in
        -n)
            container_name="${2:?Missing container name}"
            shift
            ;;
        -P)
            lxc_path="${2:?Missing LXC storage path}"
            shift
            ;;
    esac
    shift
done

diagnostic_directory="$(mktemp -d)"
cleanup()
{
    local status=$?
    trap - EXIT
    if ! rm -f -- "$diagnostic_directory/start.log" "$diagnostic_directory/config" ||
        ! rmdir -- "$diagnostic_directory"; then
        echo "Failed to remove LXC diagnostic files in $diagnostic_directory." >&2
    fi
    exit "$status"
}
trap cleanup EXIT

# Snapshot before startup: the SDK destroys a failed discovery container.
if [[ -n "$container_name" && -n "$lxc_path" ]]; then
    if ! cp -- "$lxc_path/$container_name/config" "$diagnostic_directory/config"; then
        echo "Unable to snapshot LXC config for $container_name in $lxc_path." >&2
    fi
fi

started_at="$(date '+%Y-%m-%d %H:%M:%S')"
if "$real_lxc_start" "${arguments[@]}" \
    --logfile "$diagnostic_directory/start.log" --logpriority DEBUG; then
    exit 0
else
    status=$?
fi

diagnose()
{
    local label="$1"
    shift
    printf '\n--- %s ---\n' "$label"
    if timeout 3s "$@"; then
        return
    else
        local diagnostic_status=$?
        echo "Diagnostic command failed or timed out (exit $diagnostic_status): $*"
    fi
}

{
    printf '\nLXC startup diagnostics: scenario=%s container=%s path=%s exit=%s\n' \
        "${MXC_PLATFORM_SUPPORT_TEST_SCENARIO:-unknown}" "$container_name" "$lxc_path" "$status"
    diagnose "LXC DEBUG log (last 200 lines)" tail -n 200 "$diagnostic_directory/start.log"
    diagnose "Container configuration before startup" cat "$diagnostic_directory/config"
    diagnose "System default LXC configuration" cat /etc/lxc/default.conf
    diagnose "Root subordinate ID ranges" grep -H '^root:' /etc/subuid /etc/subgid
    diagnose "Probe identity" id
    diagnose "Probe cgroup, ID maps, and AppArmor profile" \
        cat /proc/self/cgroup /proc/self/uid_map /proc/self/gid_map /proc/self/attr/current
    diagnose "Cgroup mounts" findmnt --types cgroup,cgroup2
    diagnose "LXC network service" systemctl --no-pager --full status lxc-net
    diagnose "Kernel and AppArmor messages since startup (last 100 entries)" \
        journalctl --kernel --since "$started_at" --no-pager --lines=100
} >&2

exit "$status"
