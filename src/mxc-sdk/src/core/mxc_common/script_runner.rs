// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io::Write;

use crate::mxc_common::logger::Logger;
use crate::mxc_common::models::{ExecutionRequest, ScriptResponse};
use crate::mxc_common::mxc_error::MxcError;
use crate::mxc_common::validator::{
    validate_common, validate_network_policy_support, NetworkPolicySupport,
};

/// Executor-owned cooperative cancellation. It owns no native handles and installs no handlers.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct RunCancellation(std::sync::Arc<std::sync::atomic::AtomicU8>);

impl RunCancellation {
    const REQUESTED: u8 = 1;
    const OBSERVED: u8 = 2;
    const COMPLETE: u8 = 4;

    /// Returns false once the execution owner has finished cleanup.
    pub fn request(&self) -> bool {
        self.0
            .fetch_or(Self::REQUESTED, std::sync::atomic::Ordering::AcqRel)
            & Self::COMPLETE
            == 0
    }

    pub fn was_cancelled(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire) & Self::OBSERVED != 0
    }

    pub fn begin(&self) {
        // Preserve a request that arrived before a new run, but reset a reused runner.
        let _ = self.0.fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |state| (state & Self::COMPLETE != 0).then_some(0),
        );
    }

    pub fn complete(&self) {
        self.0
            .fetch_or(Self::COMPLETE, std::sync::atomic::Ordering::AcqRel);
    }

    pub fn check(&self) -> Result<(), MxcError> {
        if self.0.load(std::sync::atomic::Ordering::Acquire) & Self::REQUESTED != 0 {
            self.0
                .fetch_or(Self::OBSERVED, std::sync::atomic::Ordering::AcqRel);
            Err(MxcError::backend_error("execution cancelled"))
        } else {
            Ok(())
        }
    }
}

/// Trait for executing scripts within a containment backend.
///
/// Each backend (AppContainer, Windows Sandbox, etc.) implements this trait
/// to provide a uniform interface for `wxc-exec`.
///
/// Implementors provide [`execute`](ScriptRunner::execute) and optionally
/// [`validate_runner`](ScriptRunner::validate_runner). The provided
/// [`run`](ScriptRunner::run) method handles validation, dry-run mode,
/// and delegates to [`execute`](ScriptRunner::execute).
pub trait ScriptRunner {
    /// A cancellation signal only when this runner can cooperatively tear down its run.
    fn cancellation(&self) -> Option<RunCancellation> {
        None
    }

    /// Validate shared network support and runner-specific constraints.
    fn validate_runner(&self, request: &ExecutionRequest) -> Result<(), ScriptResponse> {
        validate_network_policy_support(request, NetworkPolicySupport::default())?;
        Ok(())
    }

    /// Execute the script inside this backend's containment and return the response.
    /// Implement this instead of `run` — validation and dry-run are handled by the trait.
    fn execute(&mut self, request: &ExecutionRequest, logger: &mut Logger) -> ScriptResponse;

    /// Entry point called by the binary. Runs shared validation, runner-specific
    /// validation, checks for dry-run mode, then delegates to
    /// [`execute`](ScriptRunner::execute).
    fn run(&mut self, request: &ExecutionRequest, logger: &mut Logger) -> ScriptResponse {
        if let Err(response) = validate_common(request) {
            return response;
        }

        if let Err(response) = self.validate_runner(request) {
            return response;
        }

        if request.dry_run {
            return ScriptResponse {
                exit_code: 0,
                ..Default::default()
            };
        }

        self.execute(request, logger)
    }
}

/// Convert a timeout value to milliseconds, treating 0 as infinite (INFINITE = `u32::MAX`).
pub fn get_timeout_milliseconds(timeout: u32) -> u32 {
    if timeout == 0 {
        u32::MAX
    } else {
        timeout
    }
}

/// The one-line dry-run verdict, including the rejection reason when there is
/// one.
fn dry_run_summary(response: &ScriptResponse) -> String {
    if response.exit_code == 0 {
        return "Dry run completed. Result: validation passed".to_string();
    }
    if response.error_message.is_empty() {
        return "Dry run completed. Result: validation failed".to_string();
    }
    format!(
        "Dry run completed. Result: validation failed: {}",
        response.error_message
    )
}

pub fn emit_dry_run_result(response: &ScriptResponse, logger: &mut Logger) {
    use std::fmt::Write;
    let _ = writeln!(logger, "{}", dry_run_summary(response));
    print!("{}", logger.get_buffer());
    emit_backend_error_envelope(response);
}

/// Print a dry-run result message to the logger, flush, and exit the process.
/// A failed dry run also emits its typed error envelope on stderr.
pub fn handle_dry_run_exit(response: &ScriptResponse, logger: &mut Logger) -> ! {
    emit_dry_run_result(response, logger);
    std::process::exit(response.exit_code);
}

/// Emit a structured JSON error envelope on stderr when a completed run carries
/// an infrastructure error message.
///
/// Shared by `wxc-exec` and `lxc-exec` so that MXC never exits non-zero on an
/// infrastructure failure without first printing a machine-readable diagnostic
/// (see issue #564). This deliberately keys off a **non-empty**
/// `error_message`: a sandboxed process that merely exits non-zero on its own
/// (a faithfully propagated guest exit code, no MXC error) leaves
/// `error_message` empty and is intentionally not annotated here.
///
/// In non-debug mode the diagnostic `Logger` is buffered and never flushed, so
/// this envelope is the only place the error surfaces to the caller.
///
/// The `code` comes from the response's
/// [`FailurePhase`](crate::mxc_common::models::FailurePhase), so a refused policy is
/// reported as `policy_validation` and a host that cannot provide the backend
/// as `backend_unavailable`, rather than both being flattened into the generic
/// `backend_error` every other failure uses. The envelope starts on a fresh line
/// because the workload's stderr may not end in a newline.
pub fn emit_backend_error_envelope(response: &ScriptResponse) {
    if let Some(line) = backend_error_envelope_line(response) {
        // A closed stderr must not change the exit code.
        let _ = writeln!(std::io::stderr(), "\n{line}");
    }
}

/// The stderr line [`emit_backend_error_envelope`] writes, if any.
fn backend_error_envelope_line(response: &ScriptResponse) -> Option<String> {
    if response.exit_code == 0 || response.error_message.is_empty() {
        return None;
    }

    if let Some(error) = response.structured_error() {
        return Some(console_error_envelope(error.clone()));
    }
    let mut envelope = serde_json::json!({
        "error": {
            "code": response.failure_phase.error_code().as_str(),
            "message": response.error_message,
        }
    });
    if !response.extended_error.is_empty() {
        envelope["error"]["extended_error"] =
            serde_json::Value::String(response.extended_error.clone());
    }
    serde_json::to_string(&envelope).ok()
}

fn console_error_envelope(mut error: crate::mxc_common::mxc_error::ErrorEnvelope) -> String {
    error.details = None;
    serde_json::to_string(&serde_json::json!({ "error": error })).unwrap_or_else(|_| {
        MxcError::backend_error("failed to serialise error envelope").to_envelope_string()
    })
}

/// The stderr lines a run's warnings are emitted as, one JSON object each.
///
/// Kept separate from [`emit_warning_envelopes`] so the exact bytes a caller
/// has to parse are testable without capturing the process's stderr.
fn warning_envelope_lines(warnings: &[String]) -> Vec<String> {
    warnings
        .iter()
        .filter(|warning| !warning.trim().is_empty())
        .filter_map(|warning| {
            serde_json::to_string(&serde_json::json!({ "warning": { "message": warning } })).ok()
        })
        .collect()
}

/// Emit each warning as its own structured JSON line on stderr.
///
/// Warnings are reported on success as well as on failure, so this is separate
/// from [`emit_backend_error_envelope`] rather than folded into it. One object
/// per line keeps the stream parseable a line at a time, matching the error
/// envelope. The batch starts on a fresh line because the workload's stderr may
/// not end in a newline.
pub fn emit_warning_envelopes(warnings: &[String]) {
    let lines = warning_envelope_lines(warnings);
    if !lines.is_empty() {
        // A closed stderr must not change the exit code.
        let _ = writeln!(std::io::stderr(), "\n{}", lines.join("\n"));
    }
}

/// Emit a typed JSON error envelope on stderr for a failure raised before any
/// [`ScriptResponse`] exists, then exit with the status its code implies.
///
/// Shared by every executor entry point. Without it such a failure prints a
/// bare line and exits 1, which a caller cannot tell from a typed policy
/// rejection.
pub fn emit_mxc_error_exit(error: &MxcError) -> ! {
    // A closed stderr must not change the exit code.
    let _ = writeln!(
        std::io::stderr(),
        "{}",
        console_error_envelope(error.to_envelope())
    );
    std::process::exit(error.code.exit_code());
}

#[cfg(test)]
mod tests {
    use super::get_timeout_milliseconds;

    #[test]
    fn timeout_zero_returns_u32_max() {
        let result = get_timeout_milliseconds(0);
        assert_eq!(result, u32::MAX);
    }

    #[test]
    fn timeout_non_zero_returns_same_value() {
        let value = 1500u32;
        let result = get_timeout_milliseconds(value);
        assert_eq!(result, value);
    }

    #[test]
    fn error_envelope_is_noop_without_error() {
        use crate::mxc_common::models::ScriptResponse;
        // exit 0 => no-op; non-zero but empty message (clean sandbox exit) => no-op.
        assert!(super::backend_error_envelope_line(&ScriptResponse {
            exit_code: 0,
            error_message: "ignored on success".to_string(),
            ..Default::default()
        })
        .is_none());
        assert!(super::backend_error_envelope_line(&ScriptResponse {
            exit_code: 1,
            error_message: String::new(),
            ..Default::default()
        })
        .is_none());
    }

    #[test]
    fn error_envelope_carries_the_code_for_each_failure_kind() {
        use crate::mxc_common::models::ScriptResponse;
        let cases = [
            (ScriptResponse::rejected("refused"), "policy_validation"),
            (
                ScriptResponse::unavailable("missing"),
                "backend_unavailable",
            ),
            (ScriptResponse::error("broke"), "backend_error"),
        ];
        for (response, code) in cases {
            let line = super::backend_error_envelope_line(&response).expect(code);
            let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(parsed["error"]["code"], code, "{line}");
            assert_eq!(parsed["error"]["message"], response.error_message);
        }
    }

    #[test]
    fn error_envelope_includes_extended_error_when_present() {
        use crate::mxc_common::models::ScriptResponse;
        let line = super::backend_error_envelope_line(&ScriptResponse {
            extended_error: "WIN32_ERROR(1920)".to_string(),
            ..ScriptResponse::unavailable("backend unavailable")
        })
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["error"]["extended_error"], "WIN32_ERROR(1920)");
    }

    #[test]
    fn policy_errors_keep_details_for_explicit_serialization_not_console_output() {
        use crate::mxc_common::models::ScriptResponse;
        use crate::mxc_common::mxc_error::{ApiFailure, MxcError};
        let error = MxcError::policy_validation("Creation refused.")
            .with_api_failure(
                ApiFailure::new("CreateProcessSecurityEnvironment").with_native_code("0x800704EC"),
            )
            .with_remediation("Prepare a restricted request.")
            .with_details(serde_json::json!({
                "policyFailures": {"resource": "CLI_POLICY_RESOURCE_MARKER"}
            }));
        let response = ScriptResponse::rejected("Creation refused.").with_error(error.clone());
        for line in [
            super::backend_error_envelope_line(&response).unwrap(),
            super::console_error_envelope(error.to_envelope()),
        ] {
            assert!(!line.contains("CLI_POLICY_RESOURCE_MARKER"), "{line}");
            let value: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert!(value["error"].get("details").is_none());
            assert_eq!(value["error"]["code"], "policy_validation");
            assert_eq!(
                value["error"]["operation"],
                "CreateProcessSecurityEnvironment"
            );
            assert_eq!(value["error"]["nativeCode"], "0x800704EC");
            assert_eq!(
                value["error"]["remediation"],
                "Prepare a restricted request."
            );
        }
        assert!(error
            .to_envelope_string()
            .contains("CLI_POLICY_RESOURCE_MARKER"));
        assert!(response
            .into_mxc_error()
            .to_envelope_string()
            .contains("CLI_POLICY_RESOURCE_MARKER"));
    }

    #[test]
    fn policy_resources_do_not_reach_process_stderr() {
        use crate::mxc_common::models::ScriptResponse;
        use crate::mxc_common::mxc_error::MxcError;
        const MODE: &str = "MXC_TEST_CONSOLE_POLICY_ERROR";
        const TEST: &str =
            "core_modules::mxc_common::script_runner::tests::policy_resources_do_not_reach_process_stderr";
        if let Ok(mode) = std::env::var(MODE) {
            let error = MxcError::policy_validation("Creation refused.").with_details(
                serde_json::json!({"policyFailures": {"resource": "CLI_POLICY_RESOURCE_MARKER"}}),
            );
            if mode == "early" {
                super::emit_mxc_error_exit(&error);
            }
            super::emit_backend_error_envelope(
                &ScriptResponse::rejected("Creation refused.").with_error(error),
            );
            return;
        }
        for mode in ["backend", "early"] {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", TEST, "--nocapture"])
                .env(MODE, mode);
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                command.creation_flags(windows::Win32::System::Threading::CREATE_NO_WINDOW.0);
            }
            let output = command.output().unwrap();
            assert_eq!(
                output.status.code(),
                Some(if mode == "early" { 1 } else { 0 })
            );
            for bytes in [&output.stdout, &output.stderr] {
                assert!(!String::from_utf8_lossy(bytes).contains("CLI_POLICY_RESOURCE_MARKER"));
            }
            let text = String::from_utf8(output.stderr).unwrap();
            let line = text.lines().find(|line| line.starts_with('{')).unwrap();
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(value["error"]["code"], "policy_validation");
            assert_eq!(value["error"]["message"], "Creation refused.");
        }
    }

    #[test]
    fn warning_lines_are_one_parseable_object_each() {
        let lines = super::warning_envelope_lines(&[
            "dacl augmentation fell back".to_string(),
            "quoted \"name\" and \\ backslash".to_string(),
        ]);

        assert_eq!(
            lines[0],
            r#"{"warning":{"message":"dacl augmentation fell back"}}"#
        );
        // A warning is free-form text, so it has to survive JSON escaping.
        let parsed: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(
            parsed["warning"]["message"],
            "quoted \"name\" and \\ backslash"
        );
    }

    #[test]
    fn blank_warnings_do_not_reach_the_stream() {
        assert!(super::warning_envelope_lines(&[String::new(), "   ".to_string()]).is_empty());
    }

    #[test]
    fn dry_run_summary_reports_why_validation_failed() {
        use crate::mxc_common::models::ScriptResponse;
        let summary = super::dry_run_summary(&ScriptResponse::rejected(
            "network.egress allow/deny rules are not supported by the selected backend",
        ));
        assert_eq!(
            summary,
            "Dry run completed. Result: validation failed: \
             network.egress allow/deny rules are not supported by the selected backend"
        );
    }

    #[test]
    fn dry_run_summary_keeps_the_bare_verdicts() {
        use crate::mxc_common::models::ScriptResponse;
        assert_eq!(
            super::dry_run_summary(&ScriptResponse {
                exit_code: 0,
                ..Default::default()
            }),
            "Dry run completed. Result: validation passed"
        );
        // A refusal that carried no message must not grow a dangling colon.
        assert_eq!(
            super::dry_run_summary(&ScriptResponse {
                exit_code: 1,
                error_message: String::new(),
                ..Default::default()
            }),
            "Dry run completed. Result: validation failed"
        );
    }
}
