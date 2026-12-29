// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Ctrl-C (SIGINT), SIGTERM and SIGHUP handling for `mxc-exec-mac`.
//!
//! Any of these stops the run at once, as in `lxc-exec`. Before the workload
//! starts, the executor just exits: setup leaves nothing behind, and the
//! `log stream` helper stops itself when this process exits. Afterwards, a
//! thread kills every process in the run and lets the executor finish
//! normally, so `captureDenials` still writes its report. A second stop
//! signal, or [`FINISH_TIMEOUT`], exits without waiting. The exit code is
//! 128 + the first signal's number, also if the executor panics while
//! stopping, such as when printing to a terminal that has closed.
//!
//! Only the executor binary turns this on: a library must not replace its
//! host's signal handling or exit its process.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};

use super::run_marker::{process_identity, signal, ProcessIdentity, RunMarker};

const SIGNALS: [Signal; 3] = [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP];
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the executor may take to finish after the kill, not counting the
/// time a run may spend collecting its `captureDenials` report. It covers the
/// run's own bounded cleanup, killing processes (5 s), with time to spare.
const FINISH_TIMEOUT: Duration = Duration::from_secs(15);

static INSTALLED: AtomicBool = AtomicBool::new(false);
static LAUNCHING: AtomicBool = AtomicBool::new(false);
/// Whether the workload is being started. The launch must lock this to end.
static SPAWNING: Mutex<bool> = Mutex::new(false);
static RECEIVED: AtomicI32 = AtomicI32::new(0);
static KILLED: AtomicBool = AtomicBool::new(false);
static WAKE_FD: AtomicI32 = AtomicI32::new(-1);
static RUN: Mutex<Option<Run>> = Mutex::new(None);

#[derive(Clone)]
struct Run {
    marker: Arc<RunMarker>,
    finish_timeout: Duration,
}

extern "C" fn handle(signal: libc::c_int) {
    let first = RECEIVED
        .compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok();
    if first && !LAUNCHING.load(Ordering::SeqCst) {
        // SAFETY: `_exit` is async-signal-safe.
        unsafe { libc::_exit(128 + signal) }
    }
    // The first byte starts the kill; a second one ends the wait to finish.
    let byte = 0u8;
    // SAFETY: `write` is async-signal-safe, and the byte outlives the call.
    unsafe {
        libc::write(
            WAKE_FD.load(Ordering::SeqCst),
            std::ptr::addr_of!(byte).cast(),
            1,
        )
    };
}

/// Stop the run and exit on Ctrl-C, SIGTERM or SIGHUP.
///
/// A signal the process was started with ignored stays ignored. One it was
/// started with blocked is unblocked, so it still stops the run. Workload
/// spawns reset these handlers before exec with
/// [`termination_signals::unblock_in_child`].
///
/// [`termination_signals::unblock_in_child`]:
///     crate::mxc_common::termination_signals::unblock_in_child
pub fn stop_run_on_signal() -> std::io::Result<()> {
    let (mut reader, writer) = UnixStream::pair()?;
    WAKE_FD.store(writer.into_raw_fd(), Ordering::SeqCst);

    let action = SigAction::new(
        SigHandler::Handler(handle),
        SaFlags::SA_RESTART,
        SigSet::empty(),
    );
    let mut handled = SigSet::empty();
    for signal in SIGNALS {
        // SAFETY: a zeroed `sigaction` is a valid output buffer, and a null
        // new action only reads the current one.
        let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
        if unsafe { libc::sigaction(signal as libc::c_int, std::ptr::null(), &mut current) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if current.sa_sigaction == libc::SIG_IGN {
            continue;
        }
        // SAFETY: `handle` only calls `_exit`, `write` and atomics, which are
        // async-signal-safe.
        unsafe { sigaction(signal, &action) }?;
        handled.add(signal);
    }
    // The stop thread inherits this, so it can take the signals even while
    // workload spawns block them on this thread.
    handled.thread_unblock()?;
    exit_on_panic_after_signal();
    std::thread::Builder::new()
        .name("mxc-stop-signals".into())
        .spawn(move || {
            // Only the signal handler writes, so this returns once one arrived.
            let _ = reader.read_exact(&mut [0u8]);
            stop_run(reader)
        })?;
    INSTALLED.store(true, Ordering::SeqCst);
    Ok(())
}

fn stop_run(mut wake: UnixStream) -> ! {
    silence_closed_terminal();
    // Lets a workload being started appear before the scan. Bounded, so a
    // launch that never returns cannot keep the executor alive.
    let deadline = Instant::now() + CLEANUP_TIMEOUT;
    while *spawning() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    // A launch still blocked means nothing started and the executor cannot
    // finish, so there is nothing to wait for. Holding the lock until exit
    // keeps the launch from ending, so the main thread cannot go on to wait
    // for or clean up the children while `kill_children` signals them.
    let spawning = spawning();
    let stuck = *spawning;
    if !stuck {
        drop(spawning);
    }
    let run = RUN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if stuck {
        kill_children();
    }
    let finish_timeout = run
        .as_ref()
        .map_or(FINISH_TIMEOUT, |run| run.finish_timeout);
    if let Some(run) = run {
        if let Err(error) = run.marker.kill_members(CLEANUP_TIMEOUT) {
            // From another thread: a write to a full stderr pipe would
            // otherwise hold up the exit below.
            let _ = std::thread::Builder::new().spawn(move || {
                let _ = writeln!(
                    std::io::stderr(),
                    "mxc-exec-mac: processes the run started could not be terminated: {error}"
                );
            });
        }
    }
    KILLED.store(true, Ordering::SeqCst);
    if !stuck {
        if wake.set_read_timeout(Some(finish_timeout)).is_ok() {
            // Returns on a second stop signal or the timeout. If the executor
            // finishes first, it exits with the same code.
            let _ = wake.read_exact(&mut [0u8]);
        }
        // `log show` may still be running, and nothing else stops it.
        kill_children();
    }
    // SAFETY: `_exit` skips flushing other threads' buffered output on purpose.
    unsafe { libc::_exit(128 + RECEIVED.load(Ordering::SeqCst)) }
}

/// SIGKILLs this process's children and everything they started. A launch
/// stuck before `exec` has a child that `sandbox_init` has not marked yet, so
/// `kill_members` cannot find it, and it would start the workload after the
/// executor exits. The `captureDenials` log collector's `log stream` and
/// `log show` are killed this way too.
fn kill_children() {
    // SAFETY: `getpid` has no preconditions.
    if let Ok(Some(executor)) = process_identity(unsafe { libc::getpid() }) {
        kill_descendants(&executor);
    }
}

/// Stops each child, kills its descendants, then kills it. Processes are
/// signaled by audit token, and only if `parent` started them, so a PID that
/// is freed and reused during the walk is never signaled.
fn kill_descendants(parent: &ProcessIdentity) {
    let mut pids = [0 as libc::pid_t; 256];
    // SAFETY: `pids` is writable for exactly the size passed.
    let count = unsafe {
        libc::proc_listchildpids(
            parent.token.pid(),
            pids.as_mut_ptr().cast(),
            std::mem::size_of_val(&pids) as libc::c_int,
        )
    };
    for &pid in pids.iter().take(count.max(0) as usize) {
        let Ok(Some(child)) = process_identity(pid) else {
            continue;
        };
        if child.parent_unique_id != parent.unique_id {
            continue;
        }
        // A stopped child cannot start more processes or reap the ones it has.
        signal(child.token, libc::SIGSTOP, &mut None);
        kill_descendants(&child);
        signal(child.token, libc::SIGKILL, &mut None);
    }
}

/// After a stop signal, a panic exits with the signal's code once the run's
/// processes are killed, instead of with the panic's.
fn exit_on_panic_after_signal() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        previous(info);
        let signal = RECEIVED.load(Ordering::SeqCst);
        if signal == 0 {
            return;
        }
        // Bounded, in case the panic is on the thread doing the kill.
        let deadline = Instant::now() + 2 * CLEANUP_TIMEOUT;
        while !KILLED.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: `_exit` is always safe to call.
        unsafe { libc::_exit(128 + signal) }
    }));
}

/// Sends stdout and stderr to `/dev/null` if their terminal has closed.
/// Writes to a closed terminal fail, and Rust's print macros panic on that,
/// which would replace the exit code with 101.
fn silence_closed_terminal() {
    let Ok(null) = File::options().write(true).open("/dev/null") else {
        return;
    };
    let byte = 0u8;
    for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: a zero-length write reads nothing. On a terminal it fails
        // only once the terminal has closed.
        let closed = unsafe {
            libc::isatty(fd) == 1 && libc::write(fd, std::ptr::addr_of!(byte).cast(), 0) < 0
        };
        if closed {
            // SAFETY: both descriptors are open; this only replaces `fd`.
            unsafe { libc::dup2(null.as_raw_fd(), fd) };
        }
    }
}

/// Held while the workload is being started.
pub(super) struct Launch {
    active: bool,
}

impl Drop for Launch {
    fn drop(&mut self) {
        if self.active {
            *spawning() = false;
        }
    }
}

fn spawning() -> MutexGuard<'static, bool> {
    SPAWNING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Lets a stop signal kill the run's processes instead of just exiting. Hold
/// the result until the workload has started. Returns `None` if a stop
/// signal already arrived, so the workload must not start. `collection_wait` is
/// how long the run may take to collect its denials after the workload ends.
pub(super) fn begin_launch(marker: &Arc<RunMarker>, collection_wait: Duration) -> Option<Launch> {
    if !INSTALLED.load(Ordering::SeqCst) {
        return Some(Launch { active: false });
    }
    *RUN.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Run {
        marker: Arc::clone(marker),
        finish_timeout: FINISH_TIMEOUT + collection_wait,
    });
    let launch = Launch { active: true };
    *spawning() = true;
    LAUNCHING.store(true, Ordering::SeqCst);
    if RECEIVED.load(Ordering::SeqCst) != 0 {
        return None;
    }
    Some(launch)
}

/// `128 + signal` if a stop signal arrived. Always `None` unless
/// [`stop_run_on_signal`] was called.
pub fn exit_code() -> Option<i32> {
    match RECEIVED.load(Ordering::SeqCst) {
        0 => None,
        signal => Some(128 + signal),
    }
}
