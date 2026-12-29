#!/bin/bash
# Run every Seatbelt sandbox test.
#
# Unlike the Bubblewrap and LXC harnesses, this one has no skip path. A
# Seatbelt suite is only ever invoked on a macOS host that is supposed to be
# able to execute it, so an absent binary, missing python3 or unreachable
# network anchor means the environment is misconfigured -- not that the test is
# inapplicable. Reporting that as "skipped" is how a gate goes green having
# verified nothing, so exit 77 is treated as a failure here. The one exception
# is the saved-log check in run_seatbelt_capture_denials_test.sh, which only
# warns when macOS is not saving kernel logs on a GitHub runner.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PASSED=0
FAILED=0
FAILURES=""

check_line_endings() {
    local files=("$SCRIPT_DIR"/run_seatbelt_*.sh "$SCRIPT_DIR"/lib/seatbelt_common.sh)
    local offenders status
    # Match a literal carriage return: BSD grep has no -P, and an unsupported
    # option would otherwise exit 2 and read as "no CRLF found".
    offenders="$(grep -l "$(printf '\r')\$" "${files[@]}")"
    status=$?
    if [ "$status" -gt 1 ]; then
        echo "ERROR: could not check line endings (grep exited $status)."
        exit 1
    fi
    if [ -n "$offenders" ]; then
        echo "ERROR: Shell scripts have Windows line endings (CRLF):"
        echo "$offenders"
        echo "Fix with: sed -i '' 's/\r\$//' ${files[*]}"
        exit 1
    fi
}

check_line_endings

if [ "$(uname -s)" != "Darwin" ]; then
    echo "ERROR: the Seatbelt suite requires macOS (found $(uname -s))."
    exit 1
fi

# Several suites assert that the sandbox denies something. Under root, a denial
# can be masked, so a pass would not mean what it says.
if [ "$(id -u)" -eq 0 ]; then
    echo "ERROR: run this suite as an unprivileged user, not root."
    exit 1
fi

run_test() {
    local name="$1"
    local script="$2"
    local rc=0
    echo "=== $name ==="
    bash "$script" || rc=$?
    if [ "$rc" = 0 ]; then
        echo "PASS: $name"
        PASSED=$((PASSED + 1))
    else
        if [ "$rc" = 77 ]; then
            echo "FAIL: $name (prerequisite absent -- this host is expected to provide it)"
        else
            echo "FAIL: $name"
        fi
        FAILED=$((FAILED + 1))
        FAILURES="$FAILURES\n  - $name"
    fi
    echo ""
}

run_test "Seatbelt Basic" "$SCRIPT_DIR/run_seatbelt_basic_test.sh"
run_test "Seatbelt Process Lifetime" "$SCRIPT_DIR/run_seatbelt_process_lifetime_test.sh"
run_test "Seatbelt Stop Signals" "$SCRIPT_DIR/run_seatbelt_stop_signals_test.sh"
run_test "Seatbelt Filesystem" "$SCRIPT_DIR/run_seatbelt_filesystem_test.sh"
run_test "Seatbelt Path Resolution" "$SCRIPT_DIR/run_seatbelt_path_resolution_test.sh"
run_test "Seatbelt Symlinks" "$SCRIPT_DIR/run_seatbelt_symlink_test.sh"
run_test "Seatbelt UNIX Sockets" "$SCRIPT_DIR/run_seatbelt_unix_socket_test.sh"
run_test "Seatbelt Directional Network" "$SCRIPT_DIR/run_seatbelt_network_test.sh"
run_test "Seatbelt Rejections" "$SCRIPT_DIR/run_seatbelt_rejections_test.sh"
run_test "Seatbelt Proxy" "$SCRIPT_DIR/run_seatbelt_proxy_test.sh"
run_test "Seatbelt Environment" "$SCRIPT_DIR/run_seatbelt_environment_test.sh"
run_test "Seatbelt UI" "$SCRIPT_DIR/run_seatbelt_ui_test.sh"
run_test "Seatbelt guiAccess" "$SCRIPT_DIR/run_seatbelt_gui_access_test.sh"
run_test "Seatbelt Options" "$SCRIPT_DIR/run_seatbelt_options_test.sh"
run_test "Seatbelt captureDenials" "$SCRIPT_DIR/run_seatbelt_capture_denials_test.sh"
run_test "Seatbelt Terminal Isolation" "$SCRIPT_DIR/run_seatbelt_tty_test.sh"
run_test "Seatbelt Profile Output" "$SCRIPT_DIR/run_seatbelt_profile_test.sh"
run_test "Seatbelt Examples" "$SCRIPT_DIR/run_seatbelt_examples_test.sh"

echo "================================"
echo "Results: $PASSED passed, $FAILED failed"
if [ $FAILED -gt 0 ]; then
    echo -e "Failures:$FAILURES"
    exit 1
fi
if [ "$PASSED" -eq 0 ]; then
    echo "ERROR: no test executed. Refusing to report success."
    exit 1
fi
