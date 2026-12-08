#!/usr/bin/env bash

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

set -euo pipefail

caller_uid="$(id -u)"
if [[ "$caller_uid" -eq 0 ]]; then
    echo "The rootless LXC workload and SDK tests must run as an ordinary user." >&2
    exit 1
fi

: "${LXC_EXEC:?Set LXC_EXEC to the built lxc-exec}"
if [[ $# -eq 0 ]]; then
    echo "Usage: $0 <SDK test command> [arguments...]" >&2
    exit 2
fi

caller="$(id -un)"
mapping_size=65536

# Select subordinate ranges assigned to this account, not root's ranges.
uid_start="$(awk -F: -v name="$caller" -v uid="$caller_uid" -v count="$mapping_size" \
    '($1 == name || $1 == uid) && $3 >= count { print $2; exit }' /etc/subuid)"
gid_start="$(awk -F: -v name="$caller" -v uid="$caller_uid" -v count="$mapping_size" \
    '($1 == name || $1 == uid) && $3 >= count { print $2; exit }' /etc/subgid)"
if [[ -z "$uid_start" || -z "$gid_start" ]]; then
    echo "Rootless LXC requires $mapping_size subordinate UIDs and GIDs assigned to $caller." >&2
    exit 1
fi

home_mode="$(stat -c '%a' "$HOME")"
config_directory="$HOME/.config/lxc"
config="$config_directory/default.conf"
mkdir -p "$config_directory"
backup_directory="$(mktemp -d "$config_directory/.mxc-ci.XXXXXX")"
config_replaced=0

restore_user_configuration()
{
    local exit_code=$?
    local cleanup_failed=0
    trap - EXIT INT TERM

    if [[ "$config_replaced" -eq 1 ]]; then
        rm -f -- "$config" || cleanup_failed=1
    fi
    if [[ -e "$backup_directory/default.conf" || -L "$backup_directory/default.conf" ]]; then
        mv -T -- "$backup_directory/default.conf" "$config" || cleanup_failed=1
    fi
    chmod "$home_mode" "$HOME" || cleanup_failed=1
    rm -f -- "$backup_directory/output.log" || cleanup_failed=1
    rmdir "$backup_directory" || cleanup_failed=1
    if [[ "$cleanup_failed" -ne 0 ]]; then
        echo "Failed to restore LXC runner configuration; backup: $backup_directory" >&2
        exit 1
    fi
    exit "$exit_code"
}

trap restore_user_configuration EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ -e "$config" || -L "$config" ]]; then
    mv -T -- "$config" "$backup_directory/default.conf"
fi
config_replaced=1

# The container's mapped root must traverse the home directory to reach its rootfs.
chmod o+x "$HOME"
cat > "$config" <<EOF
lxc.include = /etc/lxc/default.conf
lxc.idmap =
lxc.idmap = u 0 $uid_start $mapping_size
lxc.idmap = g 0 $gid_start $mapping_size
EOF

"$LXC_EXEC" ../tests/configs/lxc_rootless_no_network.json 2>&1 | tee "$backup_directory/output.log"
if ! grep -Fq MXC_ROOTLESS_OK "$backup_directory/output.log"; then
    echo "The rootless LXC workload did not print MXC_ROOTLESS_OK." >&2
    exit 1
fi

"$@"
