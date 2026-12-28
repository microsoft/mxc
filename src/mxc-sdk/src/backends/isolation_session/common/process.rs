// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Process handles, waiting, and termination for IsolationSession workloads.

use super::error::IsolationSessionError;
use super::manager::MtaReference;
use super::owned_thread::{self, Impersonation};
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
            self.wait(timeout_ms, &mut || Ok(true))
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

/// How long [`StartedProcess::terminate`] waits for a kill to land before
/// reporting success anyway. Bounded so a failed `Terminate` cannot wedge that
/// call; generous enough that a normal kill is observed synchronously.
pub(super) const TERMINATE_WAIT_MS: u32 = 5_000;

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
    /// distinguish some valid exit codes from a live process.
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
