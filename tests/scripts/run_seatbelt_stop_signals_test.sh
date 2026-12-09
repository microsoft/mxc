#!/bin/bash
# Seatbelt stop signals: Ctrl-C, SIGTERM or SIGHUP must end mxc-exec-mac and
# every process the run started, even if the workload ignores Ctrl-C. With
# --audit, the denials report must still be written.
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
PYTHON="$(command -v python3)" || fail "python3 is required to drive mxc-exec-mac through a pseudo-terminal"

TESTDIR="$(mktemp -d /private/tmp/mxc-seatbelt-stop-signals.XXXXXX)"
LEAKED=""
cleanup() {
    local pid
    for pid in $LEAKED; do kill -KILL "$pid" 2>/dev/null; done
    rm -rf "$TESTDIR" "$TESTDIR.secret" "$SEATBELT_TMP"
}
trap cleanup EXIT

cat >"$TESTDIR/detach.js" <<'EOF'
const { spawn } = require('child_process');
const fs = require('fs');
const marker = process.argv[2];
const child = spawn('/bin/sh', ['-c', '/bin/sleep 300 </dev/null >/dev/null 2>&1 & echo $! > "$0.grandchild"; echo started > "$0"; exec /bin/sleep 300', marker], {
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

cat >"$TESTDIR/stop_signals.sh" <<'EOF'
dir="$1" node="$2" tag="$3"
case "$tag" in *ignores-ctrl-c*) trap '' INT ;; esac
case "$tag" in *audit*) /bin/cat "$dir.secret" >/dev/null ;; esac
start='echo started > "$0"; exec /bin/sleep 300'
/bin/sh -c "$start" "$dir/$tag.background" </dev/null >/dev/null 2>&1 &
echo "BACKGROUND=$!"
# Own process group, so the terminal's Ctrl-C never reaches it.
/usr/bin/perl -e 'setpgrp(0, 0); exec @ARGV' /bin/sh -c "$start" "$dir/$tag.pgroup" </dev/null >/dev/null 2>&1 &
echo "PGROUP=$!"
# Its parent exits at once, leaving it to launchd.
echo "ORPHAN=$(/bin/sh -c '/bin/sh -c "$1" "$0" </dev/null >/dev/null 2>&1 & echo $!' "$dir/$tag.orphan" "$start")"
"$node" "$dir/detach.js" "$dir/$tag.detached" || exit 97
echo "GRANDCHILD=$(cat "$dir/$tag.detached.grandchild")"
for name in background pgroup orphan; do
    i=0
    while [ ! -s "$dir/$tag.$name" ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done
    [ -s "$dir/$tag.$name" ] || exit 98
done
echo "MAIN=$$"
echo SEATBELT_LIFETIME_READY
exec /bin/sleep 300
EOF

# Runs mxc-exec-mac as the foreground job of a pseudo-terminal, the way an
# interactive shell would. Once the workload is ready it either presses Ctrl-C,
# so the terminal decides which processes receive SIGINT, or sends the given
# signal to mxc-exec-mac alone.
cat >"$TESTDIR/stop_signals.py" <<'EOF'
import os, pty, select, signal, sys, termios, time

stop = sys.argv.pop(1)
pid, fd = pty.fork()
if pid == 0:
    # Session leader standing in for the user's shell. It must outlive the job,
    # as a real shell does, or its exit would hang up the job's processes.
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    # Ctrl-C would otherwise discard output not yet read, such as MXC_EXIT.
    attrs = termios.tcgetattr(0)
    attrs[3] |= termios.NOFLSH
    termios.tcsetattr(0, termios.TCSANOW, attrs)
    ready_r, ready_w = os.pipe()
    job = os.fork()
    if job == 0:
        os.setpgid(0, 0)
        os.read(ready_r, 1)
        signal.signal(signal.SIGTTOU, signal.SIG_DFL)
        signal.signal(signal.SIGINT, signal.SIG_DFL)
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
    # A shell reports death by signal N as 128+N.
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
    if stop.startswith("INT"):
        os.write(fd, b"\x03")
        if stop == "INT2":
            time.sleep(0.2)
            os.write(fd, b"\x03")
    else:
        job = int(buf.split(b"JOB=")[1].split()[0])
        os.kill(job, getattr(signal, "SIG" + stop))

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

# Stops a run with STOP (INT means pressing Ctrl-C and INT2 pressing it twice;
# TERM or HUP are sent to mxc-exec-mac alone) and checks that the run left
# nothing behind. Any further arguments go to mxc-exec-mac.
expect_stop_ends_run() {
    local name="$1" stop="$2" code="$3" config="$4" tag="$5"
    shift 5
    config="$(render "$config" TESTDIR "$TESTDIR" NODE "$NODE" NODE_ROOT "$NODE_ROOT" TAG "$tag")"
    [ -f "$config" ] || fail "config was not rendered: $config"
    OUT="$("$PYTHON" "$TESTDIR/stop_signals.py" "$stop" "$MXC_EXEC_MAC" "$@" "$config" 2>&1)"
    expect_marker "[setup] $name: workload started its descendants" "SEATBELT_LIFETIME_STARTED"
    expect_marker "[setup] $name: workload was ready to be stopped" "SEATBELT_LIFETIME_READY"
    if grep -qx "MXC_EXIT=$code" <<<"$OUT"; then
        pass "[lifetime] $name: mxc-exec-mac exited with code $code"
    else
        fail_soft "[lifetime] $name: mxc-exec-mac did not exit with code $code" \
            "$(grep "^MXC_EXIT=" <<<"$OUT")"
    fi
    expect_gone "$name: main process" MAIN
    expect_gone "$name: background job" BACKGROUND
    expect_gone "$name: child in its own process group" PGROUP
    expect_gone "$name: orphaned child" ORPHAN
    expect_gone "$name: Node detached child" DESCENDANT
    expect_gone "$name: child of the Node detached child" GRANDCHILD
}

expect_stop_ends_run "Ctrl-C without timeout" INT 130 seatbelt_stop_signals.json int
expect_stop_ends_run "Ctrl-C with timeout" INT 130 seatbelt_stop_signals_timeout.json int-timeout
expect_stop_ends_run "Ctrl-C, workload ignores it" INT 130 seatbelt_stop_signals.json int-ignores-ctrl-c
expect_stop_ends_run "SIGTERM" TERM 143 seatbelt_stop_signals_timeout.json term
expect_stop_ends_run "SIGHUP" HUP 129 seatbelt_stop_signals.json hup
expect_stop_ends_run "Ctrl-C pressed twice" INT2 130 seatbelt_stop_signals.json int-twice

# Ctrl-C ends an --audit run the same way, but the report is still written.
echo "STOP_SIGNALS_SECRET" >"$TESTDIR.secret"
expect_stop_ends_run "Ctrl-C with --audit" INT 130 seatbelt_stop_signals.json int-audit --audit
POINTER="$(grep -m1 '^{"type":"captureDenials"' <<<"$OUT")" ||
    fail "Ctrl-C with --audit: no captureDenials pointer line" "$OUT"
REPORT="$(/usr/bin/python3 -c 'import json,sys; print(json.loads(sys.argv[1])["outputPath"])' "$POINTER")" ||
    fail "Ctrl-C with --audit: unreadable pointer line" "$POINTER"
if /usr/bin/python3 - "$REPORT" "$(realpath "$TESTDIR.secret")" <<'EOF'
import json, sys
doc = json.load(open(sys.argv[1]))
sys.exit(0 if any(d["resource"] == sys.argv[2] and d["accessType"] == "read" for d in doc["denials"]) else 1)
EOF
then
    pass "[capture] Ctrl-C with --audit: the report lists the workload's read"
else
    fail_soft "[capture] Ctrl-C with --audit: the report does not list the workload's read" \
        "$(cat "$REPORT" 2>&1)"
fi
rm -f "$REPORT" "${REPORT%.json}.verbose.json"

# A sandbox cannot be applied inside another, so the child writes its error
# before exec. With stderr full and unread, that write blocks the launch, and
# SIGTERM must still end mxc-exec-mac.
STUCK_CONFIG="$(render seatbelt_stop_signals.json TESTDIR "$TESTDIR" NODE "$NODE" NODE_ROOT "$NODE_ROOT" TAG stuck)"
[ -f "$STUCK_CONFIG" ] || fail "config was not rendered: $STUCK_CONFIG"
OUT="$("$PYTHON" - "$MXC_EXEC_MAC" "$STUCK_CONFIG" <<'EOF'
import fcntl, os, signal, subprocess, sys, time
r, w = os.pipe()
flags = fcntl.fcntl(w, fcntl.F_GETFL)
fcntl.fcntl(w, fcntl.F_SETFL, flags | os.O_NONBLOCK)
try:
    while True:
        os.write(w, b"x" * 4096)
except BlockingIOError:
    pass
fcntl.fcntl(w, fcntl.F_SETFL, flags)
p = subprocess.Popen(["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)"] + sys.argv[1:],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=w)
time.sleep(1.5)
if p.poll() is not None:
    print(f"MXC_EXIT=early-{p.returncode}")
    sys.exit()
p.send_signal(signal.SIGTERM)
try:
    print(f"MXC_EXIT={p.wait(15)}")
except subprocess.TimeoutExpired:
    print("MXC_EXIT=still-running")
    p.kill()
    p.wait()
os.close(w)
while os.read(r, 65536):
    pass
EOF
)"
if grep -qx "MXC_EXIT=143" <<<"$OUT"; then
    pass "[lifetime] SIGTERM during a blocked launch: mxc-exec-mac exited with code 143"
else
    fail_soft "[lifetime] SIGTERM during a blocked launch: mxc-exec-mac did not exit with code 143" "$OUT"
fi

summary "Seatbelt stop signals"
