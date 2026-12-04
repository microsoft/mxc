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
use crate::mxc_common::state_aware_backend::ExecOutcome;
use std::sync::{Arc, Mutex, PoisonError};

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
    fn wait(
        &self,
        timeout_ms: u32,
        before_shutdown: &mut dyn FnMut() -> Result<bool, IsolationSessionError>,
    ) -> Result<ExecOutcome, IsolationSessionError> {
        // `WaitForExit` is a Win32 `WaitForSingleObject` on a kernel handle —
        // no COM round-trip. On timeout it returns -1; the ladder below then
        // decides what to do about a process that is still running.
        let waited = self
            .process
            .WaitForExit(timeout_ms)
            .map_err(|e| transport_err(op::RUN_PROCESS, "WaitForExit failed", &e))?;

        // Sampled before the ladder, which kills a survivor and so destroys the
        // evidence. `?`-propagated for the same reason the ladder propagates its
        // first query: a failure here means the kernel handle is broken, and
        // guessing "it exited" would report a fabricated outcome.
        let plan = plan_wait(timeout_ms, waited, || {
            self.process
                .ExitCode()
                .map_err(|e| transport_err(op::RUN_PROCESS, "get ExitCode failed", &e))
        })?;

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
    fn terminate(&self) -> Result<(), IsolationSessionError> {
        if let Err(error) = self.process.Terminate() {
            self.record_kill_failed(error.code().0);
            return Err(transport_err(op::RUN_PROCESS, "Terminate failed", &error));
        }
        // Wait only briefly. Success means Windows accepted the request,
        // not that the process exited or its waiter thread finished.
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

/// Shutdown ladder: if the input relay released stdin, close stdin and wait up to
/// five seconds. If still running, send Ctrl-Close and wait up to three seconds,
/// then force termination and wait for exit if needed.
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
