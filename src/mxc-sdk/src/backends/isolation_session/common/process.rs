// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Process handles, waiting, and termination for IsolationSession workloads.

use super::error::IsolationSessionError;
use super::manager::MtaReference;
use super::owned_thread::{self, Impersonation};
use crate::mxc_common::script_runner::RunCancellation;
use crate::mxc_common::state_aware_backend::ExecOutcome;

/// Stream handles belong to the process. Duplicate them before handing them to a caller.
pub(super) trait StartedProcess: Send + Sync {
    fn stdin(&self) -> u64;
    fn stdout(&self) -> u64;
    fn stderr(&self) -> u64;
    fn close(&self);
    fn close_standard_input(&self) -> Result<(), IsolationSessionError>;
    fn resize_console(&self, columns: u16, rows: u16) -> Result<(), IsolationSessionError>;
    /// Zero waits indefinitely. A timeout requires confirming the foreground process is gone.
    fn wait(
        &self,
        timeout_ms: u32,
        cancellation: Option<&RunCancellation>,
        before_shutdown: &mut dyn FnMut() -> Result<bool, IsolationSessionError>,
    ) -> Result<ExecOutcome, IsolationSessionError>;
    /// Reports whether Windows accepted termination, not whether the process exited.
    fn terminate(&self) -> Result<(), IsolationSessionError>;
    fn terminate_and_confirm(&self) -> Result<(), IsolationSessionError>;
}

/// A [`StartedProcess`] that releases the session process's pipe handles when
/// it goes out of scope.
///
/// Close-on-drop is **opt-in per consumer** rather than a property of
/// [`StartedProcess`] itself, because the two topologies need opposite things:
///
/// - The streaming consumer has no other teardown point — it hands the handles
///   to an in-process caller and never returns to this crate — so without this
///   a long-lived host would leak three handles per exec, and that host is
///   exactly who the streaming path exists for.
/// - [`IsolationSessionManager::create_process`](super::manager::IsolationSessionManager::create_process) must **not** close on the way
///   out: `RelayScope` owns that teardown and runs it once the relays are done.
pub(super) struct ClosingProcess {
    started: Box<dyn StartedProcess>,
    /// The impersonation of the manager that started the process.
    impersonation: Impersonation,
    /// Keeps the apartment alive: the threads that use the object may have none.
    _mta: MtaReference,
}

impl ClosingProcess {
    pub(super) fn new(
        started: impl StartedProcess + 'static,
        impersonation: Impersonation,
        mta: MtaReference,
    ) -> Self {
        Self {
            started: Box::new(started),
            impersonation,
            _mta: mta,
        }
    }

    pub(super) fn resize_console(
        &self,
        columns: u16,
        rows: u16,
    ) -> Result<(), IsolationSessionError> {
        owned_thread::call(&self.impersonation, || {
            self.started.resize_console(columns, rows)
        })
    }

    pub(super) fn close_standard_input(&self) -> Result<(), IsolationSessionError> {
        owned_thread::call(&self.impersonation, || self.started.close_standard_input())
    }

    pub(super) fn wait_for_exit(
        &self,
        timeout_ms: u32,
    ) -> Result<ExecOutcome, IsolationSessionError> {
        owned_thread::call(&self.impersonation, || {
            self.wait(timeout_ms, None, &mut || Ok(true))
        })
    }

    pub(super) fn terminate_process(&self) -> Result<(), IsolationSessionError> {
        owned_thread::call(&self.impersonation, || self.terminate())
    }

    pub(super) fn terminate_and_confirm_process(&self) -> Result<(), IsolationSessionError> {
        owned_thread::call(&self.impersonation, || self.terminate_and_confirm())
    }
}

impl std::ops::Deref for ClosingProcess {
    type Target = dyn StartedProcess;

    fn deref(&self) -> &Self::Target {
        self.started.as_ref()
    }
}

impl Drop for ClosingProcess {
    fn drop(&mut self) {
        let _ = owned_thread::call(&self.impersonation, || {
            self.close();
            Ok(())
        });
    }
}

/// `STILL_ACTIVE` (0x103) is exposed by the `windows` crate as
/// `STATUS_PENDING: NTSTATUS` — same numeric value, different name. A process
/// whose `ExitCode()` reads this has not exited.
///
/// **Not sufficient on its own to prove a process is running.** 259 is a legal
/// exit code, so a workload that exits with it is indistinguishable here from
/// one that never exited. Every liveness decision in this file therefore pairs
/// this with a second, independent signal; see [`plan_wait`].
pub(super) const STILL_ACTIVE: i32 = windows::Win32::Foundation::STATUS_PENDING.0;

/// What `WaitForExit` returns when the deadline elapses before the process
/// exits. Like [`STILL_ACTIVE`] this is a legal exit code in its own right, so
/// it is never used alone to conclude a timeout.
pub(super) const WAIT_FOR_EXIT_TIMEOUT: i32 = -1;

/// How long [`StartedProcess::terminate`] waits for a kill to land before
/// reporting success anyway. Bounded so a failed `Terminate` cannot wedge that
/// call; generous enough that a normal kill is observed synchronously.
pub(super) const TERMINATE_WAIT_MS: u32 = 5_000;

pub(super) fn termination_is_confirmed(waited: i32, exit_code: Option<i32>) -> bool {
    waited != WAIT_FOR_EXIT_TIMEOUT || exit_code.is_some_and(|code| code != STILL_ACTIVE)
}

/// What [`StartedProcess::wait`] should do once its wait has returned.
///
/// A value rather than a branch inside `wait`, because `wait` needs a live COM
/// process object and cannot be exercised on a host without the OS-side
/// service — so the decision it hinges on would otherwise be untestable, and a
/// regression in it silently undetectable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WaitPlan {
    /// The process exited within its deadline, or there was no deadline. This
    /// is its exit code. **The shutdown ladder must not run** — it cannot
    /// distinguish a 259 exit from a live process.
    Exited(i32),
    /// The deadline elapsed and the process is **still running**. It must be
    /// killed and confirmed dead before a timeout is reported.
    KillThenReportTimeout,
    /// The deadline elapsed, and the process then exited on its own before it
    /// could be sampled. There is nothing left to kill — the exit-code read is
    /// itself the confirmation the process is gone — but the outcome is still a
    /// timeout, because the caller's deadline was spent while it ran.
    ///
    /// Reporting the later-observed exit code here instead would hide a missed
    /// deadline. The sibling WSLc backend makes the same distinction, tracking
    /// `deadline_elapsed` separately from `timed_out` so a spent deadline is
    /// "reported stickily rather than a later-observed exit code".
    TimedOutAfterDeadline,
}

/// Decides what a completed `WaitForExit` means.
///
/// Split out from [`StartedProcess::wait`] so the rule is exercisable without an
/// OS-side isolation session: every input here is a plain integer, while the
/// call it guards needs a live process object.
///
/// `exit_code` is a closure rather than a value so the ordinary case costs no
/// extra COM round-trip — it is consulted only for the one `waited` value that
/// could mean a timeout (`-1` is also a valid process exit code).
pub(super) fn plan_wait(
    timeout_ms: u32,
    waited: i32,
    exit_code: impl FnOnce() -> Result<i32, IsolationSessionError>,
) -> Result<WaitPlan, IsolationSessionError> {
    // INFINITE: there was no deadline to miss, so the wait returned because the
    // process exited, and `waited` is its code.
    if timeout_ms == 0 || waited != WAIT_FOR_EXIT_TIMEOUT {
        return Ok(WaitPlan::Exited(waited));
    }
    // The sentinel alone proves nothing — a workload may exit with -1 — so the
    // exit code is the second, independent signal.
    let code = exit_code()?;
    match code {
        // Still running: the deadline is spent and the process must be killed.
        STILL_ACTIVE => Ok(WaitPlan::KillThenReportTimeout),
        // Genuinely ambiguous, and the one case that cannot be resolved: the
        // wait returned -1 and the process's code *is* -1, so the sentinel is
        // indistinguishable from a natural exit. Read as the exit.
        WAIT_FOR_EXIT_TIMEOUT => Ok(WaitPlan::Exited(WAIT_FOR_EXIT_TIMEOUT)),
        // The process is gone, and its code is not -1 — so the -1 the wait
        // returned cannot have been that code, and was therefore the timeout
        // sentinel. The deadline provably elapsed while the process ran, and it
        // exited in the window before this sample.
        _ => Ok(WaitPlan::TimedOutAfterDeadline),
    }
}

#[cfg(test)]
mod tests {
    use super::super::error::lifecycle_err;
    use super::*;

    #[test]
    fn bounded_termination_requires_confirmation_after_a_timeout_sentinel() {
        assert!(termination_is_confirmed(0, None));
        assert!(termination_is_confirmed(
            WAIT_FOR_EXIT_TIMEOUT,
            Some(WAIT_FOR_EXIT_TIMEOUT)
        ));
        assert!(!termination_is_confirmed(
            WAIT_FOR_EXIT_TIMEOUT,
            Some(STILL_ACTIVE)
        ));
    }

    /// The exit code a timed-out process reads, paired with the `WaitForExit`
    /// return that accompanies it.
    fn probe(value: i32) -> impl FnOnce() -> Result<i32, IsolationSessionError> {
        move || Ok(value)
    }

    #[test]
    fn timeout_needs_both_signals_not_either() {
        // The real timeout: both signals present, and the ladder must run.
        assert_eq!(
            plan_wait(5_000, WAIT_FOR_EXIT_TIMEOUT, probe(STILL_ACTIVE)).unwrap(),
            WaitPlan::KillThenReportTimeout
        );

        // A workload that exits with the wait sentinel's value. `WaitForExit`
        // reports the code rather than -1, so this is an exit.
        assert_eq!(
            plan_wait(5_000, -1, probe(-1)).unwrap(),
            WaitPlan::Exited(-1)
        );

        // A workload that exits 259 — the value `STILL_ACTIVE` also has. The
        // wait returned the code, not the sentinel, so this is an exit too.
        // Critically it must NOT be planned for the ladder: the ladder reads
        // 259 from `ExitCode()` and cannot tell it from a live process, which
        // is how a clean exit-259 became a backend error.
        assert_eq!(
            plan_wait(5_000, STILL_ACTIVE, probe(STILL_ACTIVE)).unwrap(),
            WaitPlan::Exited(STILL_ACTIVE)
        );

        // An ordinary exit.
        assert_eq!(plan_wait(5_000, 0, probe(0)).unwrap(), WaitPlan::Exited(0));
    }

    /// The sentinel with a non-`STILL_ACTIVE`, non-`-1` code means the deadline
    /// was spent and the process then exited on its own.
    ///
    /// The regression this pins: reporting that later-observed exit code hides
    /// a missed deadline. The `-1` the wait returned cannot have been the
    /// process's code (its code is 7), so it was the timeout sentinel and the
    /// deadline provably elapsed while the process ran.
    #[test]
    fn a_deadline_spent_before_a_late_exit_is_still_a_timeout() {
        assert_eq!(
            plan_wait(5_000, WAIT_FOR_EXIT_TIMEOUT, probe(7)).unwrap(),
            WaitPlan::TimedOutAfterDeadline
        );
        assert_eq!(
            plan_wait(5_000, WAIT_FOR_EXIT_TIMEOUT, probe(0)).unwrap(),
            WaitPlan::TimedOutAfterDeadline,
            "a clean exit past the deadline is still a missed deadline"
        );
    }

    /// The one irreducible collision: sentinel and exit code are both `-1`, so
    /// nothing distinguishes a timeout from a workload that exited with `-1`.
    #[test]
    fn the_sentinel_colliding_with_a_real_minus_one_exit_is_read_as_the_exit() {
        assert_eq!(
            plan_wait(5_000, WAIT_FOR_EXIT_TIMEOUT, probe(-1)).unwrap(),
            WaitPlan::Exited(-1)
        );
    }

    #[test]
    fn infinite_timeout_can_never_be_a_timeout() {
        // 0 means INFINITE. Even with the sentinel apparently present, a wait
        // with no deadline did not miss one. This is the default, so the guard
        // covers the common configuration rather than an exotic one.
        assert_eq!(
            plan_wait(0, WAIT_FOR_EXIT_TIMEOUT, probe(STILL_ACTIVE)).unwrap(),
            WaitPlan::Exited(WAIT_FOR_EXIT_TIMEOUT)
        );
    }

    #[test]
    fn exit_code_is_not_queried_unless_it_could_change_the_answer() {
        let calls = std::cell::Cell::new(0);
        let counting = || {
            calls.set(calls.get() + 1);
            Ok(STILL_ACTIVE)
        };
        assert_eq!(plan_wait(5_000, 0, counting).unwrap(), WaitPlan::Exited(0));
        assert_eq!(calls.get(), 0, "no COM round-trip for a plain exit");
    }

    #[test]
    fn unreadable_exit_code_propagates_rather_than_guessing() {
        let err = plan_wait(5_000, WAIT_FOR_EXIT_TIMEOUT, || {
            Err(lifecycle_err("handle is broken"))
        });
        assert!(
            err.is_err(),
            "a failed probe must not be reported as an exit"
        );
    }
}
