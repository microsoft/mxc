// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::error::{lifecycle_err, op, transport_err, IsolationSessionError};
use super::process::{
    plan_wait, termination_is_confirmed, StartedProcess, WaitPlan, STILL_ACTIVE, TERMINATE_WAIT_MS,
    WAIT_FOR_EXIT_TIMEOUT,
};
use crate::isolation_session_bindings::bindings::IsoSessionProcess;
use crate::mxc_common::audit::{AuditEvent, AuditEventName, KillMethod};
use crate::mxc_common::logger::Logger;
use crate::mxc_common::script_runner::RunCancellation;
use crate::mxc_common::state_aware_backend::ExecOutcome;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// A process started inside an isolation session but **not yet awaited**.
///
/// Separating start from wait is what makes streaming possible: the executor
/// path hands these handles to its own relay threads and blocks, while an
/// in-process SDK caller takes them and drives them itself.
///
/// **Handle ownership stays here.** The three pipe handles belong to the
/// `IsoSessionProcess` and are released by its `Close()`; a consumer duplicates
/// them and must never close the originals. A `0` means the stream is genuinely
/// absent, not that a getter failed — `start_process` propagates getter errors
/// rather than coercing them.
pub(super) struct StartedProcessLegacy {
    pub(super) process: IsoSessionProcess,
    pub(super) close_lock: Arc<Mutex<()>>,
    pub(super) stdout: u64,
    pub(super) stderr: u64,
    pub(super) stdin: u64,
    identity: &'static str,
    audit_logger: Mutex<Logger>,
}

impl StartedProcessLegacy {
    pub(super) fn new(
        process: IsoSessionProcess,
        identity: &'static str,
        logger: Option<&Logger>,
    ) -> Result<Self, IsolationSessionError> {
        // A getter that errors is a backend failure, not an absent stream:
        // propagate it rather than coercing to 0, which downstream treats as
        // "no handle" and silently skips the corresponding stdio relay. A
        // genuinely returned 0 still means absent and is preserved.
        let stdout = process
            .OutputHandle()
            .map_err(|e| transport_err(op::RUN_PROCESS, "get OutputHandle failed", &e))?;
        let stderr = process
            .ErrorHandle()
            .map_err(|e| transport_err(op::RUN_PROCESS, "get ErrorHandle failed", &e))?;
        let stdin = process
            .InputHandle()
            .map_err(|e| transport_err(op::RUN_PROCESS, "get InputHandle failed", &e))?;

        Ok(Self {
            process,
            close_lock: Arc::new(Mutex::new(())),
            stdout,
            stderr,
            stdin,
            identity,
            audit_logger: Mutex::new(
                logger
                    .map(Logger::clone_diagnostic_sink)
                    .unwrap_or_else(Logger::inherit_thread_diagnostic_sink),
            ),
        })
    }

    fn audit(&self, name: AuditEventName) -> AuditEvent {
        AuditEvent::new(name)
            .str("backend", "isolation_session")
            .str("identity", self.identity)
            .u64("pid", 0)
    }

    fn record_exited(&self, exit_code: i32) {
        crate::mxc_common::telemetry::log_process_event(
            self.identity,
            0,
            crate::mxc_common::telemetry::ProcessEvent::Exited(exit_code),
        );
        let mut logger = self.audit_logger.lock().unwrap_or_else(|e| e.into_inner());
        logger.log_audit_event(
            &self
                .audit(AuditEventName::ProcessExited)
                .i64("exit_code", exit_code as i64),
        );
    }

    fn record_timed_out(&self, timeout_ms: u32) {
        crate::mxc_common::telemetry::log_process_event(
            self.identity,
            0,
            crate::mxc_common::telemetry::ProcessEvent::TimedOut(timeout_ms as u64),
        );
        let mut logger = self.audit_logger.lock().unwrap_or_else(|e| e.into_inner());
        logger.log_audit_event(
            &self
                .audit(AuditEventName::ProcessTimedOut)
                .u64("timeout_ms", timeout_ms as u64),
        );
    }

    fn record_kill_failed(&self, error_code: i32) {
        crate::mxc_common::telemetry::log_process_event(
            self.identity,
            0,
            crate::mxc_common::telemetry::ProcessEvent::KillFailed(
                KillMethod::TerminateProcess.as_str(),
                error_code,
            ),
        );
        let mut logger = self.audit_logger.lock().unwrap_or_else(|e| e.into_inner());
        logger.log_audit_event(
            &self
                .audit(AuditEventName::ProcessKillFailed)
                .str("kill_method", KillMethod::TerminateProcess.as_str())
                .i64("error_code", error_code as i64),
        );
    }
}

impl StartedProcess for StartedProcessLegacy {
    /// Block until the process exits and yield its exit code, escalating
    /// through the graceful-shutdown ladder if it outlives `timeout_ms`.
    ///
    /// The *instruction sequence* is the one the relayed path runs inline, but
    /// the ladder's first two tiers are **inert for a consumer that holds
    /// duplicates of the pipe handles**:
    ///
    /// - Tier 1 closes the backend's stdin write end, but a pipe reaches EOF
    ///   only when *every* write end is closed, so tier 1 alone does not
    ///   produce EOF.
    /// - Tier 2 (`SendCtrlClose`) is ConPTY-only and returns `E_NOTIMPL`
    ///   otherwise, and a piped exec never allocates one.
    ///
    /// The ladder therefore degrades to the full 5s + 3s stall followed by
    /// tier 3's hard terminate.
    ///
    /// # Telling a timeout from an exit
    ///
    /// When cancellation is enabled, [`wait_with_cancellation`] waits on the process
    /// in short intervals, checking for cancellation between each, instead of waiting
    /// once for the process to exit.
    ///
    /// For a wait that covers the timeout deadline, report [`ExecOutcome::TimedOut`]
    /// when the deadline elapsed with the process still running, and [`ExecOutcome::Exited`] otherwise.
    ///
    /// **Neither available signal is sound alone**, because each is also a legal
    /// exit code: `WaitForExit` answers `-1` on timeout, and a timed-out
    /// process still reads [`STILL_ACTIVE`] (259) from `ExitCode()`. A workload
    /// is untrusted code and can return either value at will.
    ///
    /// Their *conjunction* establishes **whether the process was still running
    /// when it was sampled**, which is what the ladder decision needs. A process
    /// that exited cannot have exited with both values at once, so requiring
    /// both pins the live case:
    ///
    /// | Case | `WaitForExit` | `ExitCode()` | Verdict |
    /// |---|---|---|---|
    /// | still running | `-1` | `259` | `TimedOut` (after the ladder confirms it died) |
    /// | exited after the deadline | `-1` | `7` | `TimedOut` (already gone; no ladder) |
    /// | ambiguous | `-1` | `-1` | `Exited(-1)` |
    /// | exited `259` | `259` | `259` | `Exited(259)` |
    ///
    /// # A spent deadline is sticky
    ///
    /// The two reads are not atomic, so a process can exit in the window between
    /// them. That still reports [`ExecOutcome::TimedOut`]: the sentinel proves
    /// the deadline elapsed while the process was running, and a later-observed
    /// exit code does not un-spend it. Reporting that code instead would hide a
    /// missed deadline from a caller who asked for one.
    ///
    /// `TimedOut` promises the process is **gone**, not that this code killed
    /// it — a process that died on its own satisfies that just as a killed one
    /// does. The sibling WSLc backend draws the same line, tracking
    /// `deadline_elapsed` separately from `timed_out` so a spent deadline is
    /// reported "stickily rather than a later-observed exit code", and treating
    /// an already-confirmed exit as satisfying its termination check.
    ///
    /// The one irreducible case is `-1`/`-1`, where the sentinel and the exit
    /// code collide: nothing distinguishes a timeout from a workload that
    /// exited with `-1`, so it is read as the exit.
    ///
    /// # How far "gone" reaches here
    ///
    /// Both timeout paths confirm **the foreground process only**, because that
    /// is the only thing this API exposes: `IsoSessionProcess` has `Terminate`
    /// and `ExitCode` for the process it represents and no tree primitive. A
    /// descendant the workload backgrounded can therefore outlive a reported
    /// timeout on either path — the live one, which checks `ExitCode()` after
    /// the ladder, and the late-exit one, which has nothing left to terminate.
    ///
    /// That is not a gap this layer can close: descendants live in the isolation
    /// session's own user context and are reclaimed when the session is stopped
    /// and deprovisioned. Stated rather than implied, because
    /// [`ExecOutcome::TimedOut`] leaves the reach to the backend and the SDK's
    /// `WaitOutcome::TimedOut` describes process-tree backends where the kill
    /// does cover the tree.
    ///
    /// A zero `timeout_ms` short-circuits the whole test: it means INFINITE, and
    /// a wait with no deadline cannot have missed one. This is the default, so
    /// without the guard the common configuration would be the one at risk.
    ///
    /// # Why the ladder does not run for an exit
    ///
    /// The ladder exists to kill a **survivor**. Running it for a process that
    /// already exited reintroduces the very ambiguity this function avoids: its
    /// first `ExitCode()` reads 259 for a workload that exited with 259, so it
    /// walks all three tiers and cannot then tell that exit from a live
    /// process. An exited process therefore returns its code directly.
    ///
    /// `before_shutdown` stops caller-owned input copying after a timeout.
    /// Returning false skips the stdin-close grace period.
    fn wait(
        &self,
        timeout_ms: u32,
        cancellation: Option<&RunCancellation>,
        before_shutdown: &mut dyn FnMut() -> Result<bool, IsolationSessionError>,
    ) -> Result<ExecOutcome, IsolationSessionError> {
        let plan = wait_for_process(&self.process, timeout_ms, cancellation)?;

        match plan {
            // An exited process must skip shutdown: the ladder cannot
            // distinguish a real exit code of 259 from STILL_ACTIVE.
            WaitPlan::Exited(exit_code) => {
                self.record_exited(exit_code);
                return Ok(ExecOutcome::Exited(exit_code));
            }
            // The deadline was spent, but the process is already gone.
            // Nothing needs killing; retain the timeout result.
            WaitPlan::TimedOutAfterDeadline => {
                self.record_timed_out(timeout_ms);
                return Ok(ExecOutcome::TimedOut);
            }
            WaitPlan::KillThenReportTimeout => {}
        }

        self.record_timed_out(timeout_ms);
        let stdin_released = before_shutdown()?;
        let (_, terminate_error) = wait_with_graceful_shutdown(self, stdin_released)?;
        if let Some(error_code) = terminate_error {
            self.record_kill_failed(error_code);
        }
        let after = self
            .process
            .ExitCode()
            .map_err(|e| transport_err(op::RUN_PROCESS, "get ExitCode failed", &e))?;
        if after == STILL_ACTIVE {
            // A 259 exit during shutdown remains ambiguous: conservatively
            // report failure rather than claiming the process was killed.
            return Err(lifecycle_err(
                "the sandboxed process was still running after timeout shutdown; \
                 it timed out but could not be confirmed killed",
            ));
        }
        Ok(ExecOutcome::TimedOut)
    }
    fn stdin(&self) -> u64 {
        self.stdin
    }
    fn stdout(&self) -> u64 {
        self.stdout
    }
    fn stderr(&self) -> u64 {
        self.stderr
    }
    fn close(&self) {
        let _ = self.process.Close();
    }
    fn close_standard_input(&self) -> Result<(), IsolationSessionError> {
        self.process
            .CloseStandardInput()
            .map_err(|error| lifecycle_err(format!("CloseStandardInput failed: {error}")))
    }
    fn resize_console(&self, columns: u16, rows: u16) -> Result<(), IsolationSessionError> {
        self.process
            .ResizeConsole(columns, rows)
            .map_err(|error| lifecycle_err(format!("ResizeConsole failed: {error}")))
    }
    /// Kill the process now, reporting whether the kill request was *accepted*.
    ///
    /// Deliberately **not** the graceful ladder [`Self::wait`] uses. That ladder
    /// gives a well-behaved child up to eight seconds to notice a closed stdin
    /// or a Ctrl-Close, which is right for a shutdown and wrong for a caller who
    /// asked to terminate: `SandboxProcess::kill` promises to kill, and a
    /// cancellation path that takes eight seconds to act reads as a hang.
    ///
    /// The post-kill wait is **bounded**. `WaitForExit(0)` means INFINITE here,
    /// so waiting on the assumption that `Terminate` succeeded would wedge this
    /// call forever if it ever failed against a live process.
    ///
    /// That bound covers *this call only*. A caller that also owns a waiter must
    /// not infer completion from `Ok(())` and unconditionally join it. The PTY
    /// streaming adapter joins only an already-finished waiter during drop and
    /// otherwise detaches it, keeping handle destruction bounded.
    ///
    /// **What this does not tell you.** The bounded wait's result is discarded,
    /// so a `Terminate` the platform accepted but that left the process running
    /// still yields `Ok(())`. What *is* now reported is the distinction between
    /// an accepted request and a refused one: the `Err` this returns reaches the
    /// caller through `ExecHandle::terminator` and `SandboxProcess::kill`.
    /// Confirming the process actually died would need the bounded wait's result
    /// as well, which this type does not carry.
    fn terminate(&self) -> Result<(), IsolationSessionError> {
        if let Err(error) = self.process.Terminate() {
            self.record_kill_failed(error.code().0);
            return Err(transport_err(op::RUN_PROCESS, "Terminate failed", &error));
        }
        // Bounded rather than INFINITE so a `Terminate` that was accepted but
        // never took effect cannot park the caller inside this function. The
        // result is discarded because there is nowhere to report it; see the
        // note above, which also covers why this does not bound teardown.
        let _ = self.process.WaitForExit(TERMINATE_WAIT_MS);
        Ok(())
    }

    /// Force-terminate and confirm within a bounded wait that the process is gone.
    ///
    /// Setup-failure paths cannot return a public process handle, so unlike
    /// [`Self::terminate`] they must not report success merely because the
    /// terminate request was accepted.
    fn terminate_and_confirm(&self) -> Result<(), IsolationSessionError> {
        let termination_error = self.process.Terminate().err();
        if let Some(error) = &termination_error {
            self.record_kill_failed(error.code().0);
        }
        let waited = self
            .process
            .WaitForExit(TERMINATE_WAIT_MS)
            .map_err(|error| transport_err(op::RUN_PROCESS, "WaitForExit failed", &error))?;
        let exit_code =
            if waited == WAIT_FOR_EXIT_TIMEOUT {
                Some(self.process.ExitCode().map_err(|error| {
                    transport_err(op::RUN_PROCESS, "get ExitCode failed", &error)
                })?)
            } else {
                None
            };
        if termination_is_confirmed(waited, exit_code) {
            return Ok(());
        }
        if let Some(error) = termination_error {
            return Err(transport_err(op::RUN_PROCESS, "Terminate failed", &error));
        }
        Err(lifecycle_err(
            "the sandboxed process was still running after the bounded terminate wait",
        ))
    }
}

/// Wait on the process handle and resolve ambiguous exits before shutdown can change the exit code.
fn wait_for_process(
    process: &IsoSessionProcess,
    timeout_ms: u32,
    cancellation: Option<&RunCancellation>,
) -> Result<WaitPlan, IsolationSessionError> {
    // WaitForExit uses WaitForSingleObject on a kernel handle, without a round trip
    // to the session service. It returns -1 on timeout, but -1 is also a valid exit code.
    let wait = |wait_ms| {
        process
            .WaitForExit(wait_ms)
            .map_err(|e| transport_err(op::RUN_PROCESS, "WaitForExit failed", &e))
    };

    // Read the exit code before shutdown: terminating a survivor would change it.
    // Propagate a failed read rather than guessing that the process exited.
    let exit_code = || {
        process
            .ExitCode()
            .map_err(|e| transport_err(op::RUN_PROCESS, "get ExitCode failed", &e))
    };

    match cancellation {
        None => plan_wait(timeout_ms, wait(timeout_ms)?, exit_code),
        Some(cancellation_signal) => {
            let start = Instant::now();
            wait_with_cancellation(
                timeout_ms,
                cancellation_signal,
                || start.elapsed(),
                wait,
                exit_code,
            )
        }
    }
}

/// Wait in periodic intervals to check for cancellation between waits, even without
/// a deadline. When (INTERVAL_MS * 2) or less remain before the deadline, wait once for the
/// remaining time.
///
/// Edge case: an interval can end before the deadline, but the waiting thread might
/// not be scheduled again until after the deadline. If it then finds the workload has
/// exited, return its exit code: we can't tell which came first, the exit or
/// the deadline. If the final wait confirms a timeout, keep that result.
fn wait_with_cancellation(
    timeout_ms: u32,
    cancellation_signal: &RunCancellation,
    mut elapsed: impl FnMut() -> Duration,
    mut wait: impl FnMut(u32) -> Result<i32, IsolationSessionError>,
    mut exit_code: impl FnMut() -> Result<i32, IsolationSessionError>,
) -> Result<WaitPlan, IsolationSessionError> {
    const INTERVAL_MS: u32 = 150;
    loop {
        let remaining = (timeout_ms != 0)
            .then(|| timeout_ms.saturating_sub(elapsed().as_millis().min(u32::MAX as u128) as u32));

        match remaining {
            // Time ran out between checks. Read the exit code below.
            Some(0) => {}
            // Two intervals or less remain; wait once for all the remaining time.
            Some(ms) if ms <= 2 * INTERVAL_MS => {
                return plan_wait(timeout_ms, wait(ms)?, exit_code)
            }
            // There's still time left; wait another interval.
            _ => {
                let waited = wait(INTERVAL_MS)?;
                // Only WAIT_FOR_EXIT_TIMEOUT can mean the interval ended without the
                // workload exiting.
                if waited != WAIT_FOR_EXIT_TIMEOUT {
                    return Ok(WaitPlan::Exited(waited));
                }
            }
        }

        // If the exit code confirms the workload has exited, return it.
        let code = exit_code()?;
        if code != STILL_ACTIVE {
            return Ok(WaitPlan::Exited(code));
        }

        // If time ran out without a confirmed exit, handle the timeout even if Ctrl+C was pressed.
        if timeout_ms != 0 && elapsed() >= Duration::from_millis(timeout_ms.into()) {
            return Ok(WaitPlan::KillThenReportTimeout);
        }

        cancellation_signal
            .check()
            .map_err(|_| IsolationSessionError::Cancelled)?;
    }
}

/// Three-tier graceful shutdown for an `IsoSessionProcess` that's still
/// running after `WaitForExit(timeout_ms)` returns. Tier 1 asks the platform
/// to close stdin, tier 2 tries `SendCtrlClose` (ConPTY-only; `E_NOTIMPL`
/// outside ConPTY is benign), and tier 3 force-terminates, then waits
/// infinitely (`WaitForExit(0)` = INFINITE) for the kill to land.
/// Tier 1 is skipped if the caller's stdin relay has not exited.
///
/// The first `ExitCode()` query is `?`-propagated: a failure there means
/// the kernel handle is broken, and the cleanup methods on the same
/// handle are unlikely to make progress — better to surface the COM error
/// than to fire blind. Per-tier subsequent queries fall back to
/// `STILL_ACTIVE` so a transient read failure does not short-circuit the
/// escalation.
///
/// # What this does not tell you
///
/// The returned code cannot distinguish a process that exited with 259 from
/// one that is still running, because `ExitCode()` reports 259 for both. A
/// caller that needs that distinction must establish it separately —
/// [`StartedProcess::wait`] does, which is why it only calls this once it has
/// independently determined the process was still running.
fn wait_with_graceful_shutdown(
    started: &StartedProcessLegacy,
    stdin_released: bool,
) -> Result<(i32, Option<i32>), IsolationSessionError> {
    let process = &started.process;
    let mut exit_code = process
        .ExitCode()
        .map_err(|e| transport_err(op::RUN_PROCESS, "get ExitCode failed", &e))?;
    if exit_code != STILL_ACTIVE {
        return Ok((exit_code, None));
    }

    // A live relay can still hold a writer, so closing platform stdin alone
    // cannot deliver EOF. Skip that grace period if the relay did not stop.
    if stdin_released {
        {
            let _close = started
                .close_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let _ = process.CloseStandardInput();
        }
        let _ = process.WaitForExit(5000);
        exit_code = process.ExitCode().unwrap_or(STILL_ACTIVE);
        if exit_code != STILL_ACTIVE {
            return Ok((exit_code, None));
        }
    }

    let _ = process.SendCtrlClose();
    let _ = process.WaitForExit(3000);
    exit_code = process.ExitCode().unwrap_or(STILL_ACTIVE);
    if exit_code != STILL_ACTIVE {
        return Ok((exit_code, None));
    }

    let terminate_error = process.Terminate().err().map(|error| error.code().0);
    let _ = process.WaitForExit(0);
    // Unchanged from before the exec-handle reshape: this path serves the
    // executor, which needs an exit code and has no timeout channel. Failing
    // here on a 259 read would turn a workload that legitimately exited with
    // 259 into a backend error on the CLI.
    Ok((process.ExitCode().unwrap_or(-1), terminate_error))
}

#[cfg(test)]
mod wait_tests {
    use super::*;

    #[test]
    fn confirmed_exit_wins_over_pending_cancel_even_without_a_deadline() {
        for (waited, sampled, expected) in [(0, 259, 0), (259, 259, 259), (-1, -1, -1), (-1, 3, 3)]
        {
            let signal = RunCancellation::default();
            signal.request();
            let plan = wait_with_cancellation(
                0,
                &signal,
                || Duration::ZERO,
                |ms| {
                    assert!(ms > 0);
                    Ok(waited)
                },
                || Ok(sampled),
            )
            .unwrap();
            assert_eq!(plan, WaitPlan::Exited(expected));
            assert!(!signal.was_cancelled());
        }
    }

    #[test]
    fn intermediate_expiry_observes_cancellation_without_reporting_timeout() {
        let signal = RunCancellation::default();
        let result = wait_with_cancellation(
            0,
            &signal,
            || Duration::ZERO,
            |ms| {
                assert_eq!(ms, 150);
                signal.request();
                Ok(-1)
            },
            || Ok(STILL_ACTIVE),
        );
        assert!(matches!(result, Err(IsolationSessionError::Cancelled)));
        assert!(signal.was_cancelled());
    }

    #[test]
    fn final_wait_uses_the_remaining_deadline() {
        for (timeout_ms, expected_waits) in [(300, vec![300]), (301, vec![150, 141])] {
            let clock = std::cell::Cell::new(Duration::ZERO);
            let mut waits = Vec::new();
            let plan = wait_with_cancellation(
                timeout_ms,
                &RunCancellation::default(),
                || clock.get(),
                |ms| {
                    waits.push(ms);
                    clock.set(clock.get() + Duration::from_millis(u64::from(ms) + 10));
                    Ok(WAIT_FOR_EXIT_TIMEOUT)
                },
                || Ok(STILL_ACTIVE),
            )
            .unwrap();
            assert_eq!(waits, expected_waits);
            assert_eq!(plan, WaitPlan::KillThenReportTimeout);
        }
    }

    #[test]
    fn delayed_short_wait_preserves_a_confirmed_exit_before_checking_cancellation() {
        for (sample, expected) in [
            (3, WaitPlan::Exited(3)),
            (STILL_ACTIVE, WaitPlan::KillThenReportTimeout),
        ] {
            let clock = std::cell::Cell::new(Duration::ZERO);
            let signal = RunCancellation::default();
            let plan = wait_with_cancellation(
                400,
                &signal,
                || clock.get(),
                |ms| {
                    assert_eq!(ms, 150);
                    clock.set(Duration::from_millis(410));
                    signal.request();
                    Ok(WAIT_FOR_EXIT_TIMEOUT)
                },
                || Ok(sample),
            )
            .unwrap();
            assert_eq!(plan, expected);
            assert!(!signal.was_cancelled());
        }
    }

    #[test]
    fn deadline_crossed_between_polls_uses_a_fresh_exit_code() {
        let mut elapsed_ms = [0, 150, 410].into_iter();
        let mut samples = [STILL_ACTIVE, 0].into_iter();
        let mut waits = Vec::new();
        let plan = wait_with_cancellation(
            400,
            &RunCancellation::default(),
            || Duration::from_millis(elapsed_ms.next().unwrap()),
            |ms| {
                waits.push(ms);
                Ok(WAIT_FOR_EXIT_TIMEOUT)
            },
            || Ok(samples.next().unwrap()),
        )
        .unwrap();
        assert_eq!(plan, WaitPlan::Exited(0));
        assert_eq!(waits, [150]);
    }

    #[test]
    fn final_wait_timeout_wins_over_a_later_exit() {
        let plan = wait_with_cancellation(
            200,
            &RunCancellation::default(),
            || Duration::ZERO,
            |ms| {
                assert_eq!(ms, 200);
                Ok(WAIT_FOR_EXIT_TIMEOUT)
            },
            || Ok(3),
        )
        .unwrap();
        assert_eq!(plan, WaitPlan::TimedOutAfterDeadline);
    }
}
