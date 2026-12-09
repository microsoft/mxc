#!/bin/bash
# Seatbelt Ctrl-C: Ctrl-C must reach the sandboxed program with or without a
# timeout, and nothing the run started may outlive it.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/seatbelt_common.sh
. "$SCRIPT_DIR/lib/seatbelt_common.sh"

NODE="$(command -v node)" || fail "node is required by this suite"
NODE="$(realpath "$NODE")"
# Homebrew builds link Homebrew dylibs, so the sandbox needs that whole root.
case "$NODE" in
    /opt/homebrew/*) NODE_ROOT=/opt/homebrew ;;
    /usr/local/Cellar/*) NODE_ROOT=/usr/local ;;
    *) NODE_ROOT="$(dirname "$(dirname "$NODE")")" ;;
esac
PYTHON="$(command -v python3)" || fail "python3 is required to drive Ctrl-C through a pseudo-terminal"

TESTDIR="$(mktemp -d /private/tmp/mxc-seatbelt-ctrl-c.XXXXXX)"
LEAKED=""
cleanup() {
    local pid
    for pid in $LEAKED; do kill -KILL "$pid" 2>/dev/null; done
    rm -rf "$TESTDIR" "$SEATBELT_TMP"
}
trap cleanup EXIT

cat >"$TESTDIR/detach.js" <<'EOF'
const { spawn } = require('child_process');
const fs = require('fs');
const marker = process.argv[2];
const child = spawn('/bin/sh', ['-c', 'echo started > "$0"; exec /bin/sleep 300', marker], {
  detached: true,
  stdio: 'ignore',
});
child.unref();
console.log(`DESCENDANT=${child.pid}`);
const deadline = Date.now() + 10000;
const timer = setInterval(() => {
  if (fs.existsSync(marker) && fs.statSync(marker).size > 0) {
    console.log('SEATBELT_LIFETIME_STARTED');
    clearInterval(timer);
  } else if (Date.now() > deadline) {
    clearInterval(timer);
    process.exitCode = 97;
  }
}, 50);
EOF

cat >"$TESTDIR/ctrl_c.sh" <<'EOF'
dir="$1" node="$2" tag="$3"
/bin/sh -c 'echo started > "$0"; exec /bin/sleep 300' "$dir/$tag.background" </dev/null >/dev/null 2>&1 &
echo "BACKGROUND=$!"
"$node" "$dir/detach.js" "$dir/$tag.detached" || exit 97
i=0
while [ ! -s "$dir/$tag.background" ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done
[ -s "$dir/$tag.background" ] || exit 98
echo "MAIN=$$"
echo SEATBELT_LIFETIME_READY
exec /bin/sleep 300
EOF

# Runs mxc-exec-mac as the foreground job of a pseudo-terminal, the way an
# interactive shell would, and presses Ctrl-C once the workload is ready. The
# terminal, not this driver, decides which processes receive SIGINT.
cat >"$TESTDIR/ctrl_c.py" <<'EOF'
import os, pty, select, signal, sys, time

pid, fd = pty.fork()
if pid == 0:
    # Session leader standing in for the user's shell. It must outlive the job,
    # as a real shell does, or its exit would hang up the job's processes.
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    ready_r, ready_w = os.pipe()
    job = os.fork()
    if job == 0:
        os.setpgid(0, 0)
        os.read(ready_r, 1)
        signal.signal(signal.SIGTTOU, signal.SIG_DFL)
        os.execv(sys.argv[1], sys.argv[1:])
    try:
        os.setpgid(job, job)
    except OSError:
        pass
    os.tcsetpgrp(0, job)
    print(f"JOB={job}", flush=True)
    os.write(ready_w, b"x")
    _, status = os.waitpid(job, 0)
    os.tcsetpgrp(0, os.getpgrp())
    code = os.waitstatus_to_exitcode(status)
    # A shell reports death by signal N as 128+N, so SIGINT is 130 either way.
    print(f"\nMXC_EXIT={128 - code if code < 0 else code}", flush=True)
    os._exit(0)

buf = b""
is_open = True

def pump(seconds):
    global buf, is_open
    if not is_open:
        time.sleep(seconds)
        return
    if select.select([fd], [], [], seconds)[0]:
        try:
            data = os.read(fd, 4096)
        except OSError:
            data = b""
        if data:
            buf += data
        else:
            is_open = False

deadline = time.monotonic() + 30
while b"SEATBELT_LIFETIME_READY" not in buf and is_open and time.monotonic() < deadline:
    pump(0.1)
if b"SEATBELT_LIFETIME_READY" in buf:
    os.write(fd, b"\x03")

done = False
deadline = time.monotonic() + 15
while not done and time.monotonic() < deadline:
    done = os.waitpid(pid, os.WNOHANG)[0] != 0
    if not done:
        pump(0.1)
pump(0.2)

text = buf.decode(errors="replace").replace("\r", "")
sys.stdout.write(text)
if not done:
    for line in text.splitlines():
        if line.startswith("JOB="):
            try:
                os.kill(int(line[4:]), signal.SIGKILL)
            except (ValueError, OSError):
                pass
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    print("\nMXC_EXIT=still-running")
EOF

# The process named by KEY=<pid> in the output must be gone shortly after the run.
expect_gone() {
    local name="$1" key="$2" pid
    pid="$(sed -n "s/^$key=\([0-9][0-9]*\)$/\1/p" <<<"$OUT" | head -n 1)"
    [ -n "$pid" ] || fail "[setup] $name: no $key=<pid> in the output" "$OUT"
    for _ in $(seq 1 100); do
        if ! kill -0 "$pid" 2>/dev/null; then
            pass "[lifetime] $name was killed when the run ended"
            return
        fi
        sleep 0.05
    done
    LEAKED="$LEAKED $pid"
    fail_soft "[lifetime] $name outlived the run" "PID $pid was still running 5s after mxc-exec-mac returned"
}

# Ctrl-C must reach the workload with or without a timeout, and the run must
# still leave nothing behind.
expect_ctrl_c_ends_run() {
    local mode="$1" config="$2"
    config="$(render "$config" TESTDIR "$TESTDIR" NODE "$NODE" NODE_ROOT "$NODE_ROOT")"
    [ -f "$config" ] || fail "config was not rendered: $config"
    OUT="$("$PYTHON" "$TESTDIR/ctrl_c.py" "$MXC_EXEC_MAC" "$config" 2>&1)"
    expect_marker "[setup] Ctrl-C $mode: workload started its descendants" "SEATBELT_LIFETIME_STARTED"
    expect_marker "[setup] Ctrl-C $mode: Ctrl-C was sent" "SEATBELT_LIFETIME_READY"
    if grep -qx "MXC_EXIT=130" <<<"$OUT"; then
        pass "[lifetime] Ctrl-C $mode: mxc-exec-mac exited with code 130"
    else
        fail_soft "[lifetime] Ctrl-C $mode: mxc-exec-mac did not exit with code 130" \
            "$(grep "^MXC_EXIT=" <<<"$OUT")"
    fi
    expect_gone "Ctrl-C $mode: main process" MAIN
    expect_gone "Ctrl-C $mode: background job" BACKGROUND
    expect_gone "Ctrl-C $mode: Node detached child" DESCENDANT
}

expect_ctrl_c_ends_run "without timeout" seatbelt_ctrl_c.json
expect_ctrl_c_ends_run "with timeout" seatbelt_ctrl_c_timeout.json

summary "Seatbelt Ctrl-C"
