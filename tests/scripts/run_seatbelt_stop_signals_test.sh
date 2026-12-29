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
WORKLOAD_PIDS=""
LEAKED=""
cleanup() {
    local pid
    # Every process the workload leaves running ends up as this sleep; checking
    # the command avoids killing an unrelated process that reused the PID.
    for pid in $WORKLOAD_PIDS; do
        [ "$(ps -o command= -p "$pid" 2>/dev/null)" = "/bin/sleep 300" ] && kill -KILL "$pid" 2>/dev/null
    done
    for pid in $LEAKED; do kill -KILL "$pid" 2>/dev/null; done
    rm -rf "$TESTDIR" "$TESTDIR.secret" "$SEATBELT_TMP"
}
trap cleanup EXIT

# Records the PIDs the workload printed, before any check can end the script.
record_workload_pids() {
    WORKLOAD_PIDS="$WORKLOAD_PIDS $(sed -En 's/^(MAIN|BACKGROUND|PGROUP|ORPHAN|DESCENDANT|GRANDCHILD)=([0-9]+)$/\2/p' <<<"$OUT" | tr '\n' ' ')"
}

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
# signal to mxc-exec-mac alone. CLOSE closes the terminal instead, like closing
# its window: the stand-in shell forwards SIGHUP to the job and exits, and the
# terminal then hangs up the job too. A "-BLOCKED" suffix starts mxc-exec-mac
# with the stop signals blocked, as some launchers do. A "-HELD" suffix pauses
# both --audit log readers, so stopping waits on them. INT-HELD resumes them
# after HOLD_SECONDS. INTKILL-HELD kills mxc-exec-mac with SIGKILL instead of
# pressing Ctrl-C again.
cat >"$TESTDIR/stop_signals.py" <<'EOF'
import os, pty, select, signal, subprocess, sys, tempfile, termios, time

HOLD_SECONDS = 18
flags = sys.argv.pop(1).split("-")
stop = flags[0]
blocked = "BLOCKED" in flags
held = "HELD" in flags
# Once the terminal is closed, mxc-exec-mac's exit code is reported here.
exit_file = os.path.join(tempfile.gettempdir(), f"mxc-stop-signals-exit-{os.getpid()}")
group_r, group_w = os.pipe()
joined_r, joined_w = os.pipe()

# macOS kills a paused process group once no parent is left in its session,
# which would hide a `log show` that mxc-exec-mac left running. This process
# joins the group to prevent that.
def start_group_keeper():
    keeper = os.fork()
    if keeper == 0:
        group = os.read(group_r, 32)
        os.setpgid(0, int(group))
        os.write(joined_w, group)
        while True:
            signal.pause()
    return keeper

# Whether `log show` is still running up to a second after mxc-exec-mac exited.
def report_log_show(keeper):
    if select.select([joined_r], [], [], 0)[0]:
        group = os.read(joined_r, 32).decode()
        find = ["/usr/bin/pgrep", "-g", group, "-f", "^/usr/bin/log show"]
        deadline = time.monotonic() + 1
        while (left := subprocess.run(find, capture_output=True).stdout) and time.monotonic() < deadline:
            time.sleep(0.05)
        print(f"\nLOG_SHOW_LEFT={1 if left else 0}", flush=True)
    try:
        os.kill(keeper, signal.SIGKILL)
    except OSError:
        pass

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
    keeper = start_group_keeper() if held and stop in ("INT2", "INTKILL") else None
    ready_r, ready_w = os.pipe()
    job = os.fork()
    if job == 0:
        os.setpgid(0, 0)
        os.read(ready_r, 1)
        signal.signal(signal.SIGTTOU, signal.SIG_DFL)
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        if blocked:
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM, signal.SIGHUP})
        if stop == "CLOSE":
            # A no-op handler, unlike SIG_IGN, is reset when mxc-exec-mac starts.
            signal.signal(signal.SIGHUP, lambda *_: None)
            executor = os.fork()
            if executor == 0:
                os.execv(sys.argv[1], sys.argv[1:])
            code = os.waitstatus_to_exitcode(os.waitpid(executor, 0)[1])
            with open(exit_file + ".tmp", "w") as f:
                f.write(str(128 - code if code < 0 else code))
            os.rename(exit_file + ".tmp", exit_file)
            os._exit(0)
        os.execv(sys.argv[1], sys.argv[1:])
    try:
        os.setpgid(job, job)
    except OSError:
        pass
    os.tcsetpgrp(0, job)
    print(f"JOB={job}", flush=True)
    if stop == "CLOSE":
        def hang_up(*_):
            os.killpg(job, signal.SIGHUP)
            os._exit(0)
        signal.signal(signal.SIGHUP, hang_up)
    os.write(ready_w, b"x")
    _, status = os.waitpid(job, 0)
    os.tcsetpgrp(0, os.getpgrp())
    code = os.waitstatus_to_exitcode(status)
    # A shell reports death by signal N as 128+N.
    print(f"\nMXC_EXIT={128 - code if code < 0 else code}", flush=True)
    if keeper:
        report_log_show(keeper)
    os._exit(0)

buf = b""
is_open = True
done = False
closed = None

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

def wait_for_exit(seconds):
    global done
    deadline = time.monotonic() + seconds
    while not done and time.monotonic() < deadline:
        done = os.waitpid(pid, os.WNOHANG)[0] != 0
        if not done:
            pump(0.1)

def children(parent):
    out = subprocess.run(["/usr/bin/pgrep", "-P", str(parent)], capture_output=True, text=True).stdout
    return [int(p) for p in out.split()]

def command_of(pid):
    return subprocess.run(["/bin/ps", "-o", "command=", "-p", str(pid)],
                          capture_output=True, text=True).stdout

# Stops the `log stream` process that mxc-exec-mac starts for --audit.
def pause_log_stream(job):
    for collector in children(job):
        for p in children(collector):
            if command_of(p).startswith("/usr/bin/log stream"):
                os.kill(p, signal.SIGSTOP)
                return p
    return None

# Stops each `log show` mxc-exec-mac starts in the next second. It starts none
# while macOS is not saving kernel log messages.
def pause_log_show(job):
    paused = []
    until = time.monotonic() + 1
    while time.monotonic() < until:
        for p in children(job):
            if p not in paused and command_of(p).startswith("/usr/bin/log show"):
                try:
                    os.kill(p, signal.SIGSTOP)
                    paused.append(p)
                except OSError:
                    pass
        pump(0.01)
    return paused

shows = []
deadline = time.monotonic() + 30
while b"SEATBELT_LIFETIME_READY" not in buf and is_open and time.monotonic() < deadline:
    pump(0.1)
if b"SEATBELT_LIFETIME_READY" in buf:
    job = int(buf.split(b"JOB=")[1].split()[0])
    if held:
        stream = pause_log_stream(job)
        print(f"HELD={stream or 'none'}")
    if stop.startswith("INT"):
        os.write(fd, b"\x03")
        if held:
            shows = pause_log_show(job)
        if held and stop == "INT":
            wait_for_exit(HOLD_SECONDS)
            print(f"ALIVE_AFTER_HOLD={0 if done else 1}")
            for p in [stream, *shows]:
                try:
                    os.kill(p, signal.SIGCONT)
                except (OSError, TypeError):
                    pass
        if stop in ("INT2", "INTKILL"):
            if shows:
                os.write(group_w, str(shows[-1]).encode())
            wait_for_exit(1)
            print(f"ALIVE_AFTER_FIRST={0 if done else 1}")
            if not done:
                if stop == "INT2":
                    os.write(fd, b"\x03")
                else:
                    os.kill(job, signal.SIGKILL)
                second = time.monotonic()
                wait_for_exit(15)
                if done:
                    print(f"SECOND_TO_EXIT={time.monotonic() - second:.2f}")
    elif stop == "CLOSE":
        os.close(fd)
        is_open = False
        closed = time.monotonic()
        while not os.path.exists(exit_file) and time.monotonic() < closed + 15:
            time.sleep(0.05)
        close_to_exit = time.monotonic() - closed
    else:
        os.kill(job, getattr(signal, "SIG" + stop))

# After one stop signal, an --audit run may take 75s to finish.
wait_for_exit(80 if "--audit" in sys.argv and stop in ("INT", "TERM", "HUP") else 15)
pump(0.2)
for p in shows:
    if command_of(p).startswith("/usr/bin/log show"):
        os.kill(p, signal.SIGKILL)

text = buf.decode(errors="replace").replace("\r", "")
sys.stdout.write(text)
if closed is not None:
    if os.path.exists(exit_file):
        print(f"\nMXC_EXIT={open(exit_file).read()}")
        print(f"CLOSE_TO_EXIT={close_to_exit:.2f}")
        os.remove(exit_file)
    else:
        os.killpg(job, signal.SIGKILL)
        print("\nMXC_EXIT=still-running")
    if not done:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
elif not done:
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
    fail_soft "[lifetime] $name outlived the run" "PID $pid was still running 5s after mxc-exec-mac returned"
}

# Stops a run with STOP (INT means pressing Ctrl-C and INT2 pressing it twice,
# 1s apart; TERM or HUP are sent to mxc-exec-mac alone; CLOSE, INTKILL,
# -BLOCKED and -HELD are described above stop_signals.py) and checks that the run left
# nothing behind. Any further arguments go to mxc-exec-mac.
expect_stop_ends_run() {
    local name="$1" stop="$2" code="$3" config="$4" tag="$5"
    shift 5
    config="$(render "$config" TESTDIR "$TESTDIR" NODE "$NODE" NODE_ROOT "$NODE_ROOT" TAG "$tag")"
    [ -f "$config" ] || fail "config was not rendered: $config"
    OUT="$("$PYTHON" "$TESTDIR/stop_signals.py" "$stop" "$MXC_EXEC_MAC" "$@" "$config" 2>&1)"
    record_workload_pids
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
expect_stop_ends_run "Terminal closed" CLOSE 129 seatbelt_stop_signals.json close
CLOSED="$(sed -n 's/^CLOSE_TO_EXIT=//p' <<<"$OUT")"
if [ -n "$CLOSED" ] && awk -v s="$CLOSED" 'BEGIN { exit !(s < 5) }'; then
    pass "[lifetime] Terminal closed: mxc-exec-mac exited ${CLOSED}s after the terminal closed"
else
    fail_soft "[lifetime] Terminal closed: mxc-exec-mac did not exit within 5s of the terminal closing" \
        "CLOSE_TO_EXIT=${CLOSED:-none}"
fi
expect_stop_ends_run "Ctrl-C, launcher blocked the signals" INT-BLOCKED 130 seatbelt_stop_signals.json int-blocked
expect_stop_ends_run "SIGTERM, launcher blocked the signals" TERM-BLOCKED 143 seatbelt_stop_signals.json term-blocked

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

# A slow log must not cost the report: only a second Ctrl-C cuts the wait for it
# short.
NAME="Ctrl-C with --audit, slow log"
expect_stop_ends_run "$NAME" INT-HELD 130 seatbelt_stop_signals.json int-slow --audit
if grep -q "^HELD=[0-9]" <<<"$OUT" && grep -qx "ALIVE_AFTER_HOLD=1" <<<"$OUT" &&
    POINTER="$(grep -m1 '^{"type":"captureDenials"' <<<"$OUT")"; then
    REPORT="$(/usr/bin/python3 -c 'import json,sys; print(json.loads(sys.argv[1])["outputPath"])' "$POINTER")"
    rm -f "$REPORT" "${REPORT%.json}.verbose.json"
    pass "[capture] $NAME: the report was still written"
else
    fail_soft "[capture] $NAME: the report was not written" "$OUT"
fi

# The `log show` paused by a -HELD stop must be gone once mxc-exec-mac is.
expect_log_show_killed() {
    case "$(sed -n 's/^LOG_SHOW_LEFT=//p' <<<"$OUT")" in
    0) pass "[lifetime] $1: log show was killed too" ;;
    1) fail_soft "[lifetime] $1: log show was left running" ;;
    *) echo "NOTE: $1: mxc-exec-mac did not start log show, so stopping it was not checked." ;;
    esac
}

# With the log readers paused, the first Ctrl-C leaves mxc-exec-mac waiting
# for them. A second Ctrl-C must exit at once, without the report.
NAME="Ctrl-C pressed twice with --audit"
expect_stop_ends_run "$NAME" INT2-HELD 130 seatbelt_stop_signals.json int-twice --audit
if grep -q "^HELD=[0-9]" <<<"$OUT" && grep -qx "ALIVE_AFTER_FIRST=1" <<<"$OUT"; then
    pass "[lifetime] $NAME: mxc-exec-mac was still finishing after the first Ctrl-C"
else
    fail_soft "[lifetime] $NAME: the log collector was not paused or mxc-exec-mac had already exited" \
        "$(grep -E "^(HELD|ALIVE_AFTER_FIRST)=" <<<"$OUT")"
fi
SECOND="$(sed -n 's/^SECOND_TO_EXIT=//p' <<<"$OUT")"
if [ -n "$SECOND" ] && awk -v s="$SECOND" 'BEGIN { exit !(s < 2) }'; then
    pass "[lifetime] $NAME: mxc-exec-mac exited ${SECOND}s after the second Ctrl-C"
else
    fail_soft "[lifetime] $NAME: mxc-exec-mac did not exit within 2s of the second Ctrl-C" \
        "SECOND_TO_EXIT=${SECOND:-none}"
fi
expect_log_show_killed "$NAME"
if POINTER="$(grep -m1 '^{"type":"captureDenials"' <<<"$OUT")"; then
    REPORT="$(/usr/bin/python3 -c 'import json,sys; print(json.loads(sys.argv[1])["outputPath"])' "$POINTER")"
    rm -f "$REPORT" "${REPORT%.json}.verbose.json"
    fail_soft "[capture] $NAME: the report was still written" "$POINTER"
else
    pass "[capture] $NAME: the report was skipped"
fi

# Nothing in mxc-exec-mac can run after SIGKILL, so log show must stop by itself.
NAME="mxc-exec-mac killed while reading the saved log"
expect_stop_ends_run "$NAME" INTKILL-HELD 137 seatbelt_stop_signals.json int-killed --audit
expect_log_show_killed "$NAME"

# Stops mxc-exec-mac with SIGTERM before it starts the workload. "pending"
# starts it with SIGTERM already pending but blocked, so the signal arrives as
# soon as mxc-exec-mac can handle it. "helper" sends SIGTERM once mxc-exec-mac
# has started its first helper process (the --audit log collector).
cat >"$TESTDIR/stop_before_launch.py" <<'EOF'
import os, signal, subprocess, sys, time

when, output = sys.argv[1], open(sys.argv[2], "wb")

def block_pending_sigterm():
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
    os.kill(os.getpid(), signal.SIGTERM)

p = subprocess.Popen(sys.argv[3:], stdin=subprocess.DEVNULL, stdout=output, stderr=output,
                     start_new_session=True,
                     preexec_fn=block_pending_sigterm if when == "pending" else None)
if when == "helper":
    helper = None
    deadline = time.monotonic() + 10
    while helper is None and p.poll() is None and time.monotonic() < deadline:
        pids = subprocess.run(["/usr/bin/pgrep", "-P", str(p.pid)],
                              capture_output=True, text=True).stdout.split()
        helper = int(pids[0]) if pids else None
    print(f"HELPER={helper or 'none'}")
    if helper:
        os.kill(p.pid, signal.SIGTERM)
try:
    print(f"MXC_EXIT={p.wait(15)}")
except subprocess.TimeoutExpired:
    print("MXC_EXIT=still-running")
    os.killpg(p.pid, signal.SIGKILL)
    p.wait()
EOF

# Runs stop_before_launch.py and checks that mxc-exec-mac exited with 143 and
# the workload never started. Sets OUT to the driver's and mxc-exec-mac's output.
expect_stopped_before_launch() {
    local name="$1" when="$2" tag="$3" config
    shift 3
    config="$(render seatbelt_stop_signals_timeout.json TESTDIR "$TESTDIR" NODE "$NODE" NODE_ROOT "$NODE_ROOT" TAG "$tag")"
    [ -f "$config" ] || fail "config was not rendered: $config"
    OUT="$("$PYTHON" "$TESTDIR/stop_before_launch.py" "$when" "$TESTDIR/stop-$tag.log" "$MXC_EXEC_MAC" "$@" "$config" 2>&1)
$(cat "$TESTDIR/stop-$tag.log" 2>/dev/null)"
    record_workload_pids
    if grep -qx "MXC_EXIT=143" <<<"$OUT"; then
        pass "[lifetime] $name: mxc-exec-mac exited with code 143"
    else
        fail_soft "[lifetime] $name: mxc-exec-mac did not exit with code 143" "$OUT"
    fi
    # The workload creates $tag.<name> files as it starts its processes.
    if compgen -G "$TESTDIR/$tag.*" >/dev/null; then
        fail_soft "[lifetime] $name: the workload started" "$(ls "$TESTDIR/$tag".*)"
    else
        pass "[lifetime] $name: the workload never started"
    fi
}

expect_stopped_before_launch "SIGTERM pending at startup" pending pending

expect_stopped_before_launch "SIGTERM during --audit setup" helper audit-setup --audit
HELPER="$(sed -n 's/^HELPER=\([0-9][0-9]*\)$/\1/p' <<<"$OUT")"
if [ -z "$HELPER" ]; then
    fail_soft "[lifetime] SIGTERM during --audit setup: no helper process appeared" "$OUT"
else
    for _ in $(seq 1 100); do
        pgrep -g "$HELPER" >/dev/null || break
        sleep 0.05
    done
    if pgrep -g "$HELPER" >/dev/null; then
        LEAKED="$LEAKED $(pgrep -g "$HELPER" | tr '\n' ' ')"
        fail_soft "[lifetime] SIGTERM during --audit setup: the log collector outlived the run" \
            "$(ps -o pid=,command= -p "$(pgrep -g "$HELPER" | paste -sd, -)")"
    else
        pass "[lifetime] SIGTERM during --audit setup: the log collector was stopped"
    fi
fi

# A FIFO with no writer blocks reading the config. SIGTERM, blocked when
# mxc-exec-mac starts, must still end it there.
FIFO="$TESTDIR/config.fifo"
mkfifo "$FIFO"
OUT="$("$PYTHON" - "$MXC_EXEC_MAC" "$FIFO" <<'EOF'
import os, signal, subprocess, sys, time
p = subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True,
                     preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM}))
time.sleep(1)
os.kill(p.pid, signal.SIGTERM)
try:
    print(f"MXC_EXIT={p.wait(5)}")
except subprocess.TimeoutExpired:
    print("MXC_EXIT=still-running")
    os.killpg(p.pid, signal.SIGKILL)
    p.wait()
EOF
)"
if grep -qx "MXC_EXIT=143" <<<"$OUT"; then
    pass "[lifetime] SIGTERM while reading the config: mxc-exec-mac exited with code 143"
else
    fail_soft "[lifetime] SIGTERM while reading the config: mxc-exec-mac did not exit with code 143" "$OUT"
fi

# Holds part of the run, then sends SIGTERM to mxc-exec-mac. "launch" pauses
# the child mxc-exec-mac creates for the workload before that child applies
# the sandbox, so the launch never finishes. "finish" fills stderr and never
# reads it, so mxc-exec-mac blocks writing the --audit report pointer there.
cat >"$TESTDIR/stop_while_held.py" <<'EOF'
import ctypes, fcntl, glob, os, signal, subprocess, sys, tempfile, time

mode, output_path, marker_prefix = sys.argv[1:4]
command = sys.argv[4:]
libproc = ctypes.CDLL("/usr/lib/libproc.dylib")

def path_of(pid):
    buf = ctypes.create_string_buffer(4096)
    return buf.value.decode() if libproc.proc_pidpath(pid, buf, len(buf)) > 0 else None

def children(pid):
    buf = (ctypes.c_int * 64)()
    count = libproc.proc_listchildpids(pid, buf, ctypes.sizeof(buf))
    return [p for p in buf[:max(0, min(count, 64))] if p > 0]

# Maps each open descriptor of `pid` to the file it names.
def open_files(pid):
    out = subprocess.run(["/usr/sbin/lsof", "-p", str(pid), "-Ffn"],
                         capture_output=True, text=True).stdout
    files, fd = {}, None
    for line in out.splitlines():
        if line.startswith("f"):
            fd = line[1:]
        elif line.startswith("n") and fd is not None:
            files.setdefault(fd, line[1:])
    return files

# The --audit log marker probes are forked like the workload, but with
# several /dev/null descriptors for their stdio. The workload keeps the
# executor's stdout.
def is_workload(child, executor_stdout):
    files = open_files(child)
    return files.get("1") == executor_stdout and list(files.values()).count("/dev/null") < 3

def stop(p, seconds, report=True):
    os.kill(p.pid, signal.SIGTERM)
    start = time.monotonic()
    try:
        code = p.wait(seconds)
    except subprocess.TimeoutExpired:
        print("MXC_EXIT=still-running")
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        return
    if not report:
        return
    print(f"MXC_EXIT={code}")
    print(f"STOP_TO_EXIT={time.monotonic() - start:.2f}")

def signal_quietly(pid, sig):
    try:
        os.kill(pid, sig)
        return True
    except OSError:
        return False

output = open(output_path, "wb")
if mode == "launch":
    # The child is caught by polling, so a try can miss it.
    for attempt in range(1, 21):
        p = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=output,
                             start_new_session=True)
        # As macOS reports it, which may differ in case from command[0].
        executor = path_of(p.pid)
        executor_stdout = open_files(p.pid).get("1")
        held, skipped = None, set()
        deadline = time.monotonic() + 10
        while held is None and p.poll() is None and time.monotonic() < deadline:
            for child in children(p.pid):
                if child in skipped or path_of(child) != executor:
                    continue
                if not signal_quietly(child, signal.SIGSTOP):
                    continue
                time.sleep(0.05)
                if path_of(child) == executor and is_workload(child, executor_stdout):
                    held = child
                    break
                skipped.add(child)
                signal_quietly(child, signal.SIGCONT)
        if held:
            break
        if p.poll() is None:
            stop(p, 20, report=False)
        for leftover in glob.glob(marker_prefix + ".*"):
            os.remove(leftover)
    print(f"ATTEMPTS={attempt}")
    print(f"HELD={held or 'none'}")
    if held:
        # The --audit log collector is the only child leading its own group.
        for child in children(p.pid):
            try:
                leads_group = os.getpgid(child) == child
            except OSError:
                leads_group = False
            if child != held and leads_group:
                print(f"COLLECTOR={child}")
        stop(p, 20)
        # The workload would start now if the child was left behind.
        resumed = signal_quietly(held, signal.SIGCONT)
        time.sleep(3)
        print(f"HELD_CHILD_SURVIVED={1 if resumed else 0}")
        signal_quietly(held, signal.SIGKILL)
    for report in glob.glob(os.path.join(tempfile.gettempdir(), f"mxc_denials_{p.pid}_*")):
        os.remove(report)
else:
    r, w = os.pipe()
    flags = fcntl.fcntl(w, fcntl.F_GETFL)
    fcntl.fcntl(w, fcntl.F_SETFL, flags | os.O_NONBLOCK)
    try:
        while True:
            os.write(w, b"x" * 4096)
    except BlockingIOError:
        pass
    fcntl.fcntl(w, fcntl.F_SETFL, flags)
    p = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=w,
                         start_new_session=True)
    os.close(w)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and p.poll() is None:
        if b"SEATBELT_LIFETIME_READY" in open(output_path, "rb").read():
            break
        time.sleep(0.1)
    stop(p, 90)
    for report in glob.glob(os.path.join(tempfile.gettempdir(), f"mxc_denials_{p.pid}_*")):
        os.remove(report)
EOF

# Runs stop_while_held.py. Sets OUT to its and mxc-exec-mac's output.
stop_while_held() {
    local mode="$1" tag="$2" config
    shift 2
    config="$(render seatbelt_stop_signals.json TESTDIR "$TESTDIR" NODE "$NODE" NODE_ROOT "$NODE_ROOT" TAG "$tag")"
    [ -f "$config" ] || fail "config was not rendered: $config"
    OUT="$("$PYTHON" "$TESTDIR/stop_while_held.py" "$mode" "$TESTDIR/held-$tag.log" "$TESTDIR/$tag" "$MXC_EXEC_MAC" "$@" "$config" 2>&1)
$(cat "$TESTDIR/held-$tag.log" 2>/dev/null)"
    record_workload_pids
}

# Passes if STOP_TO_EXIT in OUT is at least MIN and below MAX seconds.
expect_stop_took() {
    local name="$1" min="$2" max="$3" took
    took="$(sed -n 's/^STOP_TO_EXIT=//p' <<<"$OUT")"
    if [ -n "$took" ] && awk -v t="$took" -v min="$min" -v max="$max" 'BEGIN { exit !(t >= min && t < max) }'; then
        pass "[lifetime] $name: mxc-exec-mac exited ${took}s after SIGTERM"
    else
        fail_soft "[lifetime] $name: mxc-exec-mac did not exit between ${min}s and ${max}s after SIGTERM" \
            "STOP_TO_EXIT=${took:-none}"
    fi
}

# With the launch held, mxc-exec-mac gives up on it after about 5s. The held
# child must be killed, not left to start the workload once it resumes, and
# the --audit log collector must be stopped with the processes it started.
NAME="SIGTERM while the launch is held"
stop_while_held launch launch-held --audit
if grep -q "^HELD=[0-9]" <<<"$OUT" && grep -qx "MXC_EXIT=143" <<<"$OUT"; then
    pass "[lifetime] $NAME: mxc-exec-mac exited with code 143"
else
    fail_soft "[lifetime] $NAME: the child was not held or mxc-exec-mac did not exit with code 143" "$OUT"
fi
expect_stop_took "$NAME" 4 8
if grep -qx "HELD_CHILD_SURVIVED=0" <<<"$OUT" && ! compgen -G "$TESTDIR/launch-held.*" >/dev/null; then
    pass "[lifetime] $NAME: the held child was killed and the workload never started"
else
    fail_soft "[lifetime] $NAME: the held child survived or the workload started" \
        "$(grep "^HELD_CHILD_SURVIVED=" <<<"$OUT"; ls "$TESTDIR/launch-held".* 2>/dev/null)"
fi
COLLECTOR="$(sed -n 's/^COLLECTOR=//p' <<<"$OUT" | head -n 1)"
if [ -z "$COLLECTOR" ]; then
    fail_soft "[lifetime] $NAME: no log collector appeared" "$OUT"
elif pgrep -g "$COLLECTOR" >/dev/null; then
    LEAKED="$LEAKED $(pgrep -g "$COLLECTOR" | tr '\n' ' ')"
    fail_soft "[lifetime] $NAME: the log collector outlived the run" \
        "$(ps -o pid=,command= -p "$(pgrep -g "$COLLECTOR" | paste -sd, -)")"
else
    pass "[lifetime] $NAME: the log collector was stopped"
fi

# The run's processes are killed at once, but mxc-exec-mac cannot finish, so
# it exits after about 75s: 15s, plus the 60s an --audit run may spend
# collecting denials.
NAME="SIGTERM while finishing is held"
echo "STOP_SIGNALS_SECRET" >"$TESTDIR.secret"
stop_while_held finish finish-held-audit --audit
expect_marker "[setup] $NAME: workload was ready to be stopped" "SEATBELT_LIFETIME_READY"
if grep -qx "MXC_EXIT=143" <<<"$OUT"; then
    pass "[lifetime] $NAME: mxc-exec-mac exited with code 143"
else
    fail_soft "[lifetime] $NAME: mxc-exec-mac did not exit with code 143" "$(grep "^MXC_EXIT=" <<<"$OUT")"
fi
expect_stop_took "$NAME" 74 80
expect_gone "$NAME: main process" MAIN
expect_gone "$NAME: background job" BACKGROUND
expect_gone "$NAME: child in its own process group" PGROUP
expect_gone "$NAME: orphaned child" ORPHAN
expect_gone "$NAME: Node detached child" DESCENDANT
expect_gone "$NAME: child of the Node detached child" GRANDCHILD

# A sandbox cannot be applied inside another, so the launch fails before exec.
# With stderr full and unread, the failed child must not be left blocked
# writing there, and its reason must still reach the error mxc-exec-mac reports.
STUCK_CONFIG="$(render seatbelt_stop_signals.json TESTDIR "$TESTDIR" NODE "$NODE" NODE_ROOT "$NODE_ROOT" TAG stuck)"
[ -f "$STUCK_CONFIG" ] || fail "config was not rendered: $STUCK_CONFIG"
OUT="$("$PYTHON" - "$MXC_EXEC_MAC" "$STUCK_CONFIG" <<'EOF'
import fcntl, os, select, signal, subprocess, sys, time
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
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=w,
                     start_new_session=True)
os.close(w)
time.sleep(1.5)
children = subprocess.run(["/usr/bin/pgrep", "-P", str(p.pid)], capture_output=True, text=True).stdout.split()
print(f"CHILDREN={','.join(children) or 'none'}")
stderr = b""
deadline = time.monotonic() + 15
while select.select([r], [], [], max(0, deadline - time.monotonic()))[0]:
    chunk = os.read(r, 65536)
    if not chunk:
        break
    stderr += chunk
try:
    print(f"MXC_EXIT={p.wait(max(0, deadline - time.monotonic()))}")
except subprocess.TimeoutExpired:
    print("MXC_EXIT=still-running")
    for pid in children:
        try:
            os.kill(int(pid), signal.SIGKILL)
        except OSError:
            pass
    os.killpg(p.pid, signal.SIGKILL)
    p.wait()
print(stderr.lstrip(b"x").decode(errors="replace"))
EOF
)"
if grep -qx "CHILDREN=none" <<<"$OUT"; then
    pass "[lifetime] failed launch with stderr full: no child left blocked"
else
    fail_soft "[lifetime] failed launch with stderr full: a child was left behind" "$OUT"
fi
if grep -q "^MXC_EXIT=[0-9]" <<<"$OUT" && grep -q "sandbox_init rejected the profile: ." <<<"$OUT"; then
    pass "[lifetime] failed launch with stderr full: mxc-exec-mac exited and reported sandbox_init's reason"
else
    fail_soft "[lifetime] failed launch with stderr full: no exit or no sandbox_init reason" "$OUT"
fi

summary "Seatbelt stop signals"
