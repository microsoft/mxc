#!/bin/bash
# Bubblewrap filesystem policy test
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$SCRIPT_DIR")")"
if [ -z "${LXC_EXEC:-}" ]; then
    LXC_EXEC="$REPO_DIR/src/target/release/lxc-exec"
    if [ ! -f "$LXC_EXEC" ]; then
        LXC_EXEC="$REPO_DIR/src/target/debug/lxc-exec"
    fi
fi

if [ ! -f "$LXC_EXEC" ]; then
    echo "Error: lxc-exec not found: $LXC_EXEC. Run build.sh first."
    exit 1
fi

# Set up test directories
RW_DIR="/mnt/readwrite"
RO_DIR="/mnt/readonly"
DENIED_DIR="/mnt/denied"

sudo mkdir -p "$RW_DIR" "$RO_DIR" "$DENIED_DIR"
sudo chown "$USER:$USER" "$RW_DIR"
echo "test content" | sudo tee "$RO_DIR/test.txt" > /dev/null
echo "should not see this" | sudo tee "$DENIED_DIR/secret.txt" > /dev/null

echo "Running Bubblewrap filesystem test..."
"$LXC_EXEC" --experimental "$REPO_DIR/tests/configs/bubblewrap_filesystem.json"
echo "Bubblewrap filesystem test complete."

# Verify the write succeeded
if [ -f "$RW_DIR/output.txt" ]; then
    echo "PASS: Write to readwrite path succeeded."
else
    echo "FAIL: Write to readwrite path did not produce expected file."
    exit 1
fi

# Check nested restrictions and reject parent segments through the executor.
POLICY_DIR=$(mktemp -d /tmp/mxc-bwrap-policy-paths.XXXXXX)
SHM_DIR=
trap 'rm -rf -- "$POLICY_DIR" ${SHM_DIR:+"$SHM_DIR"}' EXIT
SHM_DIR=$(mktemp -d "$(readlink -f /dev/shm)/mxc-bwrap-shm.XXXXXX")
mkdir -p "$POLICY_DIR/work/secret" "$POLICY_DIR/work/a" "$POLICY_DIR/work/b"
CANARY="$POLICY_DIR/work/secret/canary.txt"
echo HOST_ORIGINAL > "$CANARY"
DIRECT_CANARY="$POLICY_DIR/work/canary.txt"
echo HOST_ORIGINAL > "$DIRECT_CANARY"
VISIBLE="$POLICY_DIR/work/a/visible.txt"
echo VISIBLE_ORIGINAL > "$VISIBLE"
# Denying the resolver target skips its extra mount sort, which could otherwise
# hide a regression in the shared ordering of `.` paths.
RESOLVER_TARGET=$(readlink -f /etc/resolv.conf)
if [[ ! -f "$RESOLVER_TARGET" ]]; then
    echo "FAIL: the resolver fixture must resolve to an existing file."
    exit 1
fi

EXECUTOR=("$LXC_EXEC")
run_policy() {
    local filesystem="$1"
    local command="${2:-echo WORKLOAD_STARTED; cat $VISIBLE; cat $CANARY; echo MODIFIED > $CANARY}"
    cat <<EOF | "${EXECUTOR[@]}" --experimental --config /dev/stdin
{
  "version": "1.0.0",
  "containment": "bubblewrap",
  "process": {
    "commandLine": "$command",
    "timeout": 30000
  },
  "filesystem": {$filesystem}
}
EOF
}

for denied in "$DIRECT_CANARY" "$POLICY_DIR/work/secret"; do
    if [[ "$denied" == "$DIRECT_CANARY" ]]; then
        CANARY="$DIRECT_CANARY"
    else
        CANARY="$denied/canary.txt"
    fi
    for path in "$POLICY_DIR/work" "$POLICY_DIR/work/././"; do
        OUTPUT=$(run_policy "\"readwritePaths\":[\"$path\"],\"deniedPaths\":[\"$denied\",\"$RESOLVER_TARGET\"]" 2>&1 || true)
        if ! grep -q WORKLOAD_STARTED <<< "$OUTPUT" ||
            ! grep -q VISIBLE_ORIGINAL <<< "$OUTPUT" ||
            grep -q HOST_ORIGINAL <<< "$OUTPUT" ||
            [[ $(cat "$CANARY") != HOST_ORIGINAL ]]; then
            echo "FAIL: parent grant $path must preserve the deny for $denied."
            echo "$OUTPUT"
            exit 1
        fi
        echo "PASS: parent grant $path preserves the deny for $denied."
    done
done

CANARY="$POLICY_DIR/work/secret/canary.txt"
for path in "$POLICY_DIR/work/secret" "$POLICY_DIR/work/./secret"; do
    OUTPUT=$(run_policy "\"readwritePaths\":[\"$path\"],\"deniedPaths\":[\"$POLICY_DIR/work\"]" 2>&1)
    if ! grep -q WORKLOAD_STARTED <<< "$OUTPUT" ||
        ! grep -q HOST_ORIGINAL <<< "$OUTPUT" ||
        [[ $(cat "$CANARY") != MODIFIED ]]; then
        echo "FAIL: child grant $path must remain usable inside a denied parent."
        echo "$OUTPUT"
        exit 1
    fi
    echo HOST_ORIGINAL > "$CANARY"
    echo "PASS: child grant $path remains readable and writable."
done

for field in readwritePaths readonlyPaths deniedPaths; do
    for path in "$POLICY_DIR/work/secret/.." "$POLICY_DIR/work/a/../b/../" "$POLICY_DIR/work/./secret/../a"; do
        case "$field" in
            readwritePaths) filesystem="\"readwritePaths\":[\"$path\"],\"deniedPaths\":[\"$POLICY_DIR/work/secret\"]" ;;
            readonlyPaths) filesystem="\"readwritePaths\":[\"$POLICY_DIR/work\"],\"readonlyPaths\":[\"$path\"],\"deniedPaths\":[\"$POLICY_DIR/work/secret\"]" ;;
            deniedPaths) filesystem="\"readwritePaths\":[\"$POLICY_DIR/work\"],\"deniedPaths\":[\"$path\"]" ;;
        esac
        if OUTPUT=$(run_policy "$filesystem" 2>&1); then
            echo "FAIL: $field accepted a parent segment: $path"
            exit 1
        fi
        if ! grep -Fq "contains a '..' segment" <<< "$OUTPUT" ||
            ! grep -Fq "filesystem.$field" <<< "$OUTPUT" ||
            grep -q WORKLOAD_STARTED <<< "$OUTPUT" ||
            [[ $(cat "$CANARY") != HOST_ORIGINAL ]]; then
            echo "FAIL: invalid $field must reject before the workload runs."
            echo "$OUTPUT"
            exit 1
        fi
    done
done
echo "PASS: parent segments rejected; canonical nested policies preserved."

# Require exit status 0 and every marker, each at the start of a line.
expect_success() {
    local description="$1" filesystem="$2" command="$3" marker status=0
    shift 3
    OUTPUT=$(run_policy "$filesystem" "$command" 2>&1) || status=$?
    for marker in "$@"; do
        if [[ $status -ne 0 ]] || ! grep -q "^$marker" <<< "$OUTPUT"; then
            echo "FAIL: $description (exit status $status, expected 0 and $marker)."
            echo "$OUTPUT"
            exit 1
        fi
    done
    echo "PASS: $description."
}

DEV_NULL_CHECK="cat $VISIBLE; echo discarded > /dev/null && echo DEV_NULL_WRITABLE"
# In the host's /proc, process 1 is in another PID namespace than the workload.
# The quotes are escaped for the JSON string in run_policy.
PROC_CHECK='init=$(readlink /proc/1/ns/pid) && self=$(readlink /proc/self/ns/pid) && [ -n \"$init\" ] && [ \"$init\" = \"$self\" ] && echo PROC_PRIVATE'
expect_success "a readonlyPaths entry of / keeps /dev/null writable and /proc private" \
    '"readonlyPaths":["/"]' "$DEV_NULL_CHECK; $PROC_CHECK" \
    VISIBLE_ORIGINAL DEV_NULL_WRITABLE PROC_PRIVATE

# MXC refuses a writable grant of / to a user who cannot write there, so this
# case runs in a temporary root that the user owns. The host's / is not changed.
# unshare builds that root, not an outer bwrap: AppArmor on Ubuntu 26.04 takes
# the capabilities of bwrap's children away, so bwrap cannot start inside bwrap.
# bwrap cannot start in a plain chroot either, so the root is moved to / first.
DISPOSABLE_ROOT="$POLICY_DIR/root"
mkdir "$DISPOSABLE_ROOT"
cp "$LXC_EXEC" "$DISPOSABLE_ROOT/lxc-exec"
EXECUTOR=(unshare --user --map-current-user --keep-caps --mount bash -euc '
    root="$1"
    mount --bind "$root" "$root"
    for path in /dev /proc /usr /bin /sbin /lib /lib64 /etc "$2"; do
        if [[ -L "$path" ]]; then
            ln -s "$(readlink "$path")" "$root$path"
        elif [[ -d "$path" ]]; then
            mkdir -p "$root$path"
            mount --rbind "$path" "$root$path"
        fi
    done
    shift 2
    cd "$root"
    # In util-linux 2.39, mount fails here if it cannot write its mount table.
    mount --no-mtab --move . /
    exec unshare --root=. setpriv --inh-caps=-all --ambient-caps=-all -- /lxc-exec "$@"
' bash "$DISPOSABLE_ROOT" "$POLICY_DIR/work")
expect_success "a readwritePaths entry of / keeps /dev/null writable and /proc private" \
    '"readwritePaths":["/"]' "$DEV_NULL_CHECK; echo ROOT_WRITTEN > /written.txt; $PROC_CHECK" \
    VISIBLE_ORIGINAL DEV_NULL_WRITABLE PROC_PRIVATE
if ! grep -q ROOT_WRITTEN "$DISPOSABLE_ROOT/written.txt"; then
    echo "FAIL: a readwritePaths entry of / must write to the granted root."
    exit 1
fi
EXECUTOR=("$LXC_EXEC")

# Entries for paths under /dev and /proc still apply on top of a grant of /.
echo SHM_ORIGINAL > "$SHM_DIR/input"
expect_success "entries for /dev/shm and /proc apply on top of a grant of /" \
    "\"readonlyPaths\":[\"/\"],\"readwritePaths\":[\"$SHM_DIR\"],\"deniedPaths\":[\"/proc\"]" \
    "cat $SHM_DIR/input; echo SHM_MODIFIED > $SHM_DIR/input; [ -e /proc/version ] || echo PROC_MASKED; $DEV_NULL_CHECK" \
    SHM_ORIGINAL PROC_MASKED DEV_NULL_WRITABLE
if ! grep -q SHM_MODIFIED "$SHM_DIR/input"; then
    echo "FAIL: a readwritePaths entry under /dev/shm must reach the host directory."
    exit 1
fi
expect_success "a deniedPaths entry for a file in the private /proc masks it" \
    '"readonlyPaths":["/"],"deniedPaths":["/proc/version"]' \
    "grep -q . /proc/version || echo VERSION_MASKED; grep -q . /proc/uptime && echo PROC_VISIBLE" \
    VERSION_MASKED PROC_VISIBLE

# This script's own process exists on the host and not in the sandbox.
for filesystem in "\"readonlyPaths\":[\"/\"],\"deniedPaths\":[\"/proc/$$/environ\"]" \
    "\"readonlyPaths\":[\"/\",\"/proc/$$\"]" "\"deniedPaths\":[\"/proc/$$/environ\"]"; do
    if OUTPUT=$(run_policy "$filesystem" 2>&1); then
        echo "FAIL: an entry for a host process was accepted: $filesystem"
        echo "$OUTPUT"
        exit 1
    fi
    if ! grep -Fq "'/proc/$$" <<< "$OUTPUT" ||
        ! grep -Fq "names a process of the host" <<< "$OUTPUT" ||
        grep -q WORKLOAD_STARTED <<< "$OUTPUT"; then
        echo "FAIL: an entry for a host process must be rejected before the workload runs."
        echo "$OUTPUT"
        exit 1
    fi
done
echo "PASS: entries for a host process are rejected."

# Clean up
sudo rm -rf "$RW_DIR" "$RO_DIR" "$DENIED_DIR"
