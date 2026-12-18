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
ROOT_HOME=$(mktemp -d "$RW_DIR/.mxc-bwrap-root.XXXXXX")
trap 'rm -rf -- "$POLICY_DIR" "$ROOT_HOME"; sudo rm -rf -- "$RW_DIR" "$RO_DIR" "$DENIED_DIR"' EXIT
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

run_policy() {
    local filesystem="$1"
    cat <<EOF | "$LXC_EXEC" --experimental --config /dev/stdin
{
  "version": "1.0.0",
  "containment": "bubblewrap",
  "process": {
    "commandLine": "echo WORKLOAD_STARTED; cat $VISIBLE; cat $CANARY; echo MODIFIED > $CANARY",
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

# Give the caller a writable / in a private host root.
ROOT_HOST=$(sudo mktemp -d "$RO_DIR/.mxc-bwrap-host.XXXXXX")
sudo unshare --mount --propagation private -- \
    bash -s -- "$ROOT_HOST" "$LXC_EXEC" "$RESOLVER_TARGET" <<'HOST_SETUP'
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
host_root="$1"
mount --bind "$host_root" "$host_root"
mkdir -p "$host_root/oldroot" "$host_root/tmp" "$host_root$(dirname "$3")"
cp -L /etc/resolv.conf "$host_root$3"
for path in /usr /bin /sbin /lib* /etc /sys; do
    mkdir -p "$host_root$path"
    mount --rbind "$path" "$host_root$path"
    mount -o remount,bind,ro "$host_root$path"
done
for path in /dev /proc; do
    mkdir -p "$host_root$path"
    mount --rbind "$path" "$host_root$path"
done
install -m 0555 "$2" "$host_root/lxc-exec"
chmod 1777 "$host_root/tmp"
chown nobody "$host_root"
cd "$host_root"

# Switch roots without requiring the optional pivot_root executable.
python3 - <<'PIVOT_ROOT'
import ctypes

libc = ctypes.CDLL(None, use_errno=True)
libc.pivot_root.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
if libc.pivot_root(b".", b"oldroot"):
    raise OSError(ctypes.get_errno(), "pivot_root failed")
PIVOT_ROOT
umount -l /oldroot
rmdir /oldroot
runuser -u nobody -- env HOME=/tmp bash -s <<'ROOT_CASES'
set -euo pipefail
ROOT_CANARY=/root-grant.txt
for field in readwritePaths readonlyPaths; do
    echo HOST_ORIGINAL > "$ROOT_CANARY"
    if ! OUTPUT=$(cat <<EOF | /lxc-exec --experimental --config /dev/stdin 2>&1
{
  "version": "1.0.0",
  "containment": "bubblewrap",
  "network": {"egress": {"default": "deny"}},
  "process": {
    "cwd": "/",
    "commandLine": "set -eu; grep -qx HOST_ORIGINAL '$ROOT_CANARY'; if echo MODIFIED > '$ROOT_CANARY'; then echo ROOT_WRITE_SUCCEEDED; else echo ROOT_WRITE_REJECTED; fi",
    "timeout": 30000
  },
  "filesystem": {"$field": ["/"]}
}
EOF
    ); then
        echo "$OUTPUT"
        echo "FAIL: explicit / $field workload did not run."
        exit 1
    fi
    EXPECTED_ROOT_CONTENT=HOST_ORIGINAL
    if [[ "$field" == readwritePaths ]]; then
        EXPECTED_ROOT_CONTENT=MODIFIED
    fi
    if ! grep -qFx "$EXPECTED_ROOT_CONTENT" "$ROOT_CANARY"; then
        echo "$OUTPUT"
        echo "FAIL: explicit / $field must leave the host fixture as $EXPECTED_ROOT_CONTENT."
        exit 1
    fi
    echo "PASS: explicit / $field leaves the host fixture as $EXPECTED_ROOT_CONTENT."
done
ROOT_CASES
HOST_SETUP

mkdir "$ROOT_HOME/workspace"
ROOT_PATH="/mxc-root-control-$(basename "$ROOT_HOME")"
check_root_write_restrictions() {
    local NETWORK_CONFIG="$1" OUTPUT
    if ! OUTPUT=$(cat <<EOF | "$LXC_EXEC" --experimental --config /dev/stdin 2>&1
{
  "version": "1.0.0",
  "containment": "bubblewrap",
  $NETWORK_CONFIG
  "process": {
    "cwd": "$ROOT_HOME/workspace",
    "commandLine": "set -eu; test -d '$ROOT_HOME'; echo GRANTED > output.txt; if touch '$ROOT_HOME/outside.txt' 2>/dev/null; then echo HOME_WRITE_SUCCEEDED; else echo HOME_WRITE_REJECTED; fi; if mkdir '$ROOT_PATH' 2>/dev/null; then echo ROOT_WRITE_SUCCEEDED; else echo ROOT_WRITE_REJECTED; fi; echo PRIVATE > /tmp/mxc-root-control; grep -qx PRIVATE /tmp/mxc-root-control; rm /tmp/mxc-root-control; echo DEVICE_CONTROL > /dev/null; test -r /proc/self/status; echo ROOT_CONTROLS_READY",
    "timeout": 30000
  },
  "filesystem": {
    "readwritePaths": ["$ROOT_HOME/workspace"]
  }
}
EOF
    ); then
        echo "$OUTPUT"
        echo "FAIL: filesystem workload did not run with $NETWORK_CONFIG"
        exit 1
    fi
    if ! grep -qFx HOME_WRITE_REJECTED <<< "$OUTPUT" ||
        ! grep -qFx ROOT_WRITE_REJECTED <<< "$OUTPUT" ||
        ! grep -qFx ROOT_CONTROLS_READY <<< "$OUTPUT" ||
        ! grep -qFx GRANTED "$ROOT_HOME/workspace/output.txt"; then
        echo "$OUTPUT"
        echo "FAIL: uncovered sandbox directories must reject writes while grants and private temporary storage stay writable with $NETWORK_CONFIG"
        exit 1
    fi
    echo "PASS: uncovered root and home reject writes; grants, private /tmp, /dev, and /proc remain usable with $NETWORK_CONFIG"
}

check_root_write_restrictions '"network": {"egress": {"default": "deny"}},'

if ! command -v slirp4netns >/dev/null 2>&1; then
    echo "SKIP: networked filesystem cases require slirp4netns; isolated filesystem checks passed."
    exit 77
fi

check_root_write_restrictions '"network": {"egress": {"default": "allow"}},'
check_root_write_restrictions '"runtimeConfig": {"networkProxy": "http://127.0.0.1:9"},'
