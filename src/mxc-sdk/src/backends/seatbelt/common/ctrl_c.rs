// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Ctrl-C handling for `mxc-exec-mac`.
//!
//! Before the workload starts, Ctrl-C ends `mxc-exec-mac` at once. Setup
//! leaves nothing that needs cleaning up: the `log stream` helper stops itself
//! when this process exits.
//!
//! Once the workload is starting, it runs in the executor's foreground process
//! group, so the terminal delivers Ctrl-C to it directly and the workload
//! decides whether to exit. The executor only records the signal and keeps
//! waiting, so the run's cleanup still happens once the workload exits.
//!
//! Only the executor binary turns this on: a library must not replace its
//! host's signal handling.

use std::sync::atomic::{AtomicBool, Ordering};

use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};

/// Exit code of an executor interrupted by Ctrl-C (128 + SIGINT).
pub const EXIT_CODE: i32 = 130;

static WORKLOAD_STARTING: AtomicBool = AtomicBool::new(false);
static RECEIVED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle(_: libc::c_int) {
    if !WORKLOAD_STARTING.load(Ordering::SeqCst) {
        // SAFETY: `_exit` is async-signal-safe.
        unsafe { libc::_exit(EXIT_CODE) }
    }
    RECEIVED.store(true, Ordering::SeqCst);
}

/// Exit on Ctrl-C until the workload starts; after that, record it and let the
/// workload decide.
///
/// A SIGINT the process was started with ignored stays ignored, so the
/// workload still inherits that. Workload spawns reset the handler before exec
/// with [`termination_signals::unblock_in_child`].
///
/// [`termination_signals::unblock_in_child`]:
///     crate::mxc_common::termination_signals::unblock_in_child
pub fn defer_until_workload_exits() -> std::io::Result<()> {
    let action = SigAction::new(
        SigHandler::Handler(handle),
        SaFlags::SA_RESTART,
        SigSet::empty(),
    );
    // SAFETY: `handle` only calls `_exit` or stores to an atomic, both of
    // which are async-signal-safe.
    let previous = unsafe { sigaction(Signal::SIGINT, &action) }?;
    if previous.handler() == SigHandler::SigIgn {
        // SAFETY: restores the disposition replaced above.
        unsafe { sigaction(Signal::SIGINT, &previous) }?;
    }
    Ok(())
}

/// Stop exiting on Ctrl-C because the workload is about to start. Returns
/// false if Ctrl-C arrived during setup, so the caller must not start it.
pub(crate) fn workload_starting() -> bool {
    WORKLOAD_STARTING.store(true, Ordering::SeqCst);
    !received()
}

/// Whether Ctrl-C arrived after the workload started. Always false unless
/// [`defer_until_workload_exits`] was called.
pub fn received() -> bool {
    RECEIVED.load(Ordering::SeqCst)
}
