#!/bin/bash
# Bubblewrap process environment.
#
# The sandbox is built with `--clearenv`, so whatever the child gets comes from
# MXC. Before schema 0.9 that was only `process.env` — with none supplied the
# child had no `PATH` at all and command resolution fell through to the shell's
# own fallback, which varies by distribution. 0.9 adds a default block and gives
# `process.env` a four-state contract; this asserts all four, plus that the host
# environment still never leaks in.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$SCRIPT_DIR")")"
CONFIG_DIR="$REPO_DIR/tests/configs"
LXC_EXEC="$REPO_DIR/src/target/release/lxc-exec"

if [ ! -f "$LXC_EXEC" ]; then
    LXC_EXEC="$REPO_DIR/src/target/debug/lxc-exec"
fi

if [ ! -f "$LXC_EXEC" ]; then
    echo "Error: lxc-exec not found. Run build.sh first."
    exit 1
fi

PASS_COUNT=0
OUT=""
RC=0

fail() {
    echo "FAIL: $1"
    [ $# -gt 1 ] && echo "--- output ---" && echo "$2" && echo "--------------"
    exit 1
}

pass() {
    echo "PASS: $1"
    PASS_COUNT=$((PASS_COUNT + 1))
}

run_config() {
    RC=0
    OUT=$("$LXC_EXEC" --experimental "$CONFIG_DIR/$1" 2>&1) || RC=$?
}

expect_ok() {
    local label="$1" marker="$2"
    [ "$RC" = 0 ] || fail "$label (exit $RC, expected 0)" "$OUT"
    grep -qF "$marker" <<<"$OUT" || fail "$label (missing '$marker')" "$OUT"
    pass "$label"
}

expect_absent() {
    local label="$1" marker="$2"
    ! grep -qF "$marker" <<<"$OUT" || fail "$label (unexpected '$marker')" "$OUT"
    pass "$label"
}

DEFAULT_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Exported here rather than set by a config: the guarantee is unconditional, so
# it must hold for a request that never mentions it.
export MXC_LEAK_PROBE="BWRAP_HOST_ENV_LEAKED"

# The cases below that supply no PATH assert HOME rather than PATH or TERM.
# Bubblewrap runs the workload under the *host's* `/bin/sh`, which differs by
# distro, and a shell started without these assigns its own: dash (Debian,
# Ubuntu) fabricates a PATH that is byte-for-byte DEFAULT_PATH, while bash
# (RHEL) fabricates both a shorter PATH -- `/usr/local/bin:/usr/bin`, the very
# gap issue #1153 is about -- and `TERM=dumb`. So neither reports what MXC
# passed, and neither their presence nor their absence proves anything. HOME is
# not fabricated by either, so it is what witnesses the default block. Where a
# case must still show the default block was not added, it asserts the block's
# own TERM value is absent, which no shell fabricates. That `resolved_env` is
# exactly empty is asserted directly by `an_explicitly_empty_env_stays_empty` /
# `a_supplied_env_is_used_verbatim` in `bwrap_command.rs`, which reads the env
# MXC builds instead of the child's.

run_config bwrap_env_default_block.json
expect_ok "an omitted env gets the default PATH" "PATH=[$DEFAULT_PATH]"
expect_ok "an omitted env gets HOME" "HOME=[/tmp]"
expect_ok "an omitted env gets TERM" "TERM=[xterm-256color]"
expect_ok "a host environment variable does not leak in" "LEAK=[]"
expect_absent "the host value itself does not appear" "BWRAP_HOST_ENV_LEAKED"

# No `process.cwd` resolves no directory, so no HOME -- policy mounts land
# after `--tmpfs /tmp`, so /tmp is not guaranteed private.
run_config bwrap_env_no_cwd.json
expect_ok "an unresolved working directory leaves HOME unset" "HOME=[]"
expect_ok "the rest of the default block still applies" "PATH=[$DEFAULT_PATH]"
expect_ok "an unset HOME is not the host's" "LEAK=[]"

run_config bwrap_env_empty.json
expect_ok "an empty env runs" "ENV_PROBE_DONE"
expect_ok "an empty env suppresses HOME" "HOME=[]"
expect_absent "an empty env adds no default TERM" "TERM=[xterm-256color]"
expect_ok "an empty env inherits nothing from the host" "LEAK=[]"

run_config bwrap_env_verbatim.json
expect_ok "a supplied env is honored" "FOO=[bar]"
expect_ok "a supplied env adds no default HOME" "HOME=[]"
expect_absent "a supplied env adds no default TERM" "TERM=[xterm-256color]"
# A supplied PATH is the one case no shell can fabricate over: the variable is
# set, so the child reports exactly what MXC passed and no fragment of the
# default block's PATH survives.
expect_ok "a supplied PATH is used verbatim" "PATH=[/mxc-probe/bin:/usr/bin:/bin]"
expect_absent "a supplied PATH is not merged with the default" "PATH=[$DEFAULT_PATH"

run_config bwrap_env_inherit.json
expect_ok "inheritDefaultEnv keeps the default PATH" "PATH=[$DEFAULT_PATH]"
expect_ok "inheritDefaultEnv keeps the default HOME" "HOME=[/tmp]"
expect_ok "inheritDefaultEnv adds the caller's variable" "FOO=[bar]"
expect_ok "a caller entry overrides the same-named default" "TERM=[vt100]"

# `--clearenv` only changes the workload's environment. bwrap itself is the
# sandbox's PID 1 and keeps the environment it was started with, which the
# workload can read from /proc. The config sweeps every pid in the sandbox and
# counts only after a successful read, so a pid that cannot be read is reported
# as unreadable instead of passing with a zero count.
run_config bwrap_env_host_environ.json
expect_ok "the probe ran" "ENV_PROBE_DONE"
expect_ok "a supplied env reaches the command" "FOO=[bar]"
expect_ok "a successful read of the command's own environ holds the supplied env" "CONTROL_SELF=[1]"
expect_ok "the sandbox's pid 1 environ is readable" "READABLE_1=[yes]"
expect_ok "no host variable in the sandbox's pid 1 environ" "LEAK_1=[0]"
expect_absent "the host value itself does not appear" "BWRAP_HOST_ENV_LEAKED"
if grep -q 'READABLE_[0-9]*=\[no\]' <<<"$OUT"; then
    fail "a sandbox pid's environ could not be read" "$OUT"
fi
if grep -q 'LEAK_[0-9]*=\[[1-9]' <<<"$OUT"; then
    fail "a host variable is readable from /proc" "$OUT"
fi
pass "no sandbox pid exposes a host variable"

ARGUMENT_LIMIT_CONFIG="$(mktemp)" || fail "could not create the argument-limit config"
trap 'rm -f "$ARGUMENT_LIMIT_CONFIG"' EXIT
python3 - "$ARGUMENT_LIMIT_CONFIG" <<'PY' || fail "could not write the argument-limit config"
import json
import sys

with open(sys.argv[1], "w", encoding="utf-8") as config:
    json.dump(
        {
            "version": "1.0.0",
            "containerId": "CLI-bubblewrap-Argument-limit",
            "containment": "bubblewrap",
            "process": {
                "commandLine": "echo BWRAP_ARGUMENT_LIMIT_WORKLOAD_RAN",
                "timeout": 20000,
                "env": [f"MXC_ARGUMENT_{index}=value" for index in range(3001)],
            },
        },
        config,
    )
PY
RC=0
OUT=$("$LXC_EXEC" --experimental "$ARGUMENT_LIMIT_CONFIG" 2>&1) || RC=$?
[ "$RC" != 0 ] || fail "an oversized request was accepted" "$OUT"
grep -qE 'Bubblewrap: argument count [0-9]+ exceeds maximum of 9000' <<<"$OUT" ||
    fail "an oversized request did not report the argument limit" "$OUT"
expect_absent "an oversized request does not run the workload" "BWRAP_ARGUMENT_LIMIT_WORKLOAD_RAN"
pass "an oversized request reports the argument limit"

DENIED_PATHS_DIR="$(mktemp -d)" || fail "could not create the denied-path fixtures"
trap 'rm -f -- "$ARGUMENT_LIMIT_CONFIG"; rm -rf -- "$DENIED_PATHS_DIR"' EXIT
python3 - "$DENIED_PATHS_DIR" <<'PY' || fail "could not write the denied-path fixtures"
import json
import sys
from pathlib import Path

fixture_dir = Path(sys.argv[1])
denied_dir = fixture_dir / "denied-files"
denied_dir.mkdir()
denied_paths = []
for index in range(5000):
    denied_file = denied_dir / f"file-{index}"
    denied_file.touch()
    denied_paths.append(str(denied_file))

for filename, paths in (
    ("below-limit.json", denied_paths[:1]),
    ("above-limit.json", denied_paths),
):
    with (fixture_dir / filename).open("w", encoding="utf-8") as config:
        json.dump(
            {
                "version": "1.0.0",
                "containerId": "CLI-bubblewrap-Denied-argument-limit",
                "containment": "bubblewrap",
                "filesystem": {
                    "readonlyPaths": [str(denied_dir)],
                    "deniedPaths": paths,
                },
                "process": {
                    "commandLine": "echo BWRAP_ARGUMENT_LIMIT_WORKLOAD_RAN",
                    "timeout": 20000,
                },
            },
            config,
        )
PY
RC=0
OUT=$("$LXC_EXEC" --experimental "$DENIED_PATHS_DIR/below-limit.json" 2>&1) || RC=$?
expect_ok "a below-limit denied-path request runs" "BWRAP_ARGUMENT_LIMIT_WORKLOAD_RAN"

RC=0
OUT=$("$LXC_EXEC" --experimental "$DENIED_PATHS_DIR/above-limit.json" 2>&1) || RC=$?
[ "$RC" != 0 ] || fail "an oversized denied-path request was accepted" "$OUT"
grep -qE 'Bubblewrap: argument count [0-9]+ exceeds maximum of 9000' <<<"$OUT" ||
    fail "an oversized denied-path request did not report the argument limit" "$OUT"
expect_absent "an oversized denied-path request does not run the workload" "BWRAP_ARGUMENT_LIMIT_WORKLOAD_RAN"
pass "an oversized denied-path request reports the argument limit"

echo "All $PASS_COUNT Bubblewrap environment assertions passed."
