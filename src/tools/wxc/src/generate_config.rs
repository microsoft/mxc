// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io::{Read, Write};
use std::path::Path;

use mxc_sdk::learning_mode_core::DenialsDocument;
use mxc_sdk::mxc_common::models::ExecutionRequest;
use mxc_sdk::mxc_common::mxc_error::MxcError;
use mxc_sdk::mxc_common::script_runner::emit_warning_envelopes;
use mxc_sdk::process_container_common::config_generation::prepare_baseline;
use serde_json::json;

use super::audit;
mod verify;

fn read_json(path: &Path, limit: u64) -> Result<String, MxcError> {
    let mut buffer = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(limit + 1).read_to_string(&mut buffer))
        .map_err(|e| MxcError::malformed_request(format!("cannot read generation input: {e}")))?;
    if buffer.len() as u64 > limit {
        return Err(MxcError::malformed_request(
            "generation input exceeds its byte limit",
        ));
    }
    Ok(buffer)
}

fn read_denials(path: &Path) -> Result<DenialsDocument, MxcError> {
    serde_json::from_str(&read_json(path, 32 * 1024 * 1024)?)
        .map_err(|e| MxcError::malformed_request(format!("invalid actionable denials JSON: {e}")))
}

fn capture_once(
    mut request: ExecutionRequest,
    default_baseline: bool,
) -> Result<DenialsDocument, MxcError> {
    super::validate_audit_request(&request).map_err(MxcError::policy_validation)?;
    let (context, _) =
        audit::prepare_request(&mut request, None).map_err(MxcError::backend_error)?;
    if default_baseline {
        eprintln!(
            "[generate-config] No baseline supplied; using the default deny-by-default baseline."
        );
    }
    eprintln!("[generate-config] WARNING: running the workload once in permissive audit mode; denied accesses may be allowed.");

    // Piped execution closes stdin and drains both output streams during wait. Only the
    // proposal, never workload-controlled text, is written to the CLI's stdout.
    let mut child = mxc_sdk::mxc_engine::spawn_execution_request(&request, false)
        .map_err(|e| e.into_mxc_error())?;
    let result = child.wait();
    emit_warning_envelopes(&child.warnings());
    let code =
        result.map_err(|e| MxcError::backend_error(format!("audit workload failed: {e}")))?;
    let mut metadata = child.output_metadata().cloned();
    let (capture, warnings) = audit::finish_capture(metadata.as_mut(), &context)
        .map_err(|e| MxcError::backend_error(format!("audit finalization failed: {e}")))?;
    emit_warning_envelopes(&warnings);
    eprintln!("[audit] artifacts written to {}", context.log_dir.display());
    if capture.summary.exit_code != code {
        return Err(MxcError::backend_error(
            "audit capture does not match the workload's exit code",
        ));
    }
    if code != 0 {
        eprintln!("[generate-config] Audit workload exited with code {code}; this proposal is not a successful verification.");
    }
    Ok(capture)
}

pub(super) fn run(
    path: Option<&str>,
    audit: bool,
    baseline: Option<&str>,
    argv: &[String],
    proposal_only: bool,
    check: Option<&str>,
    max_retries: u32,
) -> Result<i32, MxcError> {
    let saved = match (path, audit) {
        (Some(path), false) => Some(read_denials(Path::new(path))?),
        (None, true) => None,
        _ => return Err(MxcError::malformed_request(
            "--generate-config requires either a saved denials JSON path or --audit, but not both",
        )),
    };
    let baseline = baseline
        .map(|path| read_json(Path::new(path), 8 * 1024 * 1024))
        .transpose()?;
    let original = prepare_baseline(baseline.as_deref(), argv)?;
    let check = check.map(verify::HostCheck::open).transpose()?;
    if audit || !proposal_only {
        super::install_executor_ctrl_handler().map_err(|e| {
            MxcError::backend_error(format!(
                "cannot install executor console-control handler: {e}"
            ))
        })?;
    }
    let capture = match saved {
        Some(capture) => capture,
        None => capture_once(original.request_for_capture()?, baseline.is_none())?,
    };
    let mut proposal = original.propose(&capture)?;
    let audit_code = if audit { capture.summary.exit_code } else { 0 };
    let (verification, exit_code) = if proposal_only || audit_code != 0 {
        let reason = if proposal_only {
            "proposalOnly"
        } else {
            "auditFailed"
        };
        (
            json!({"status":"notRun", "reason":reason, "attempts":[]}),
            Ok(audit_code),
        )
    } else {
        verify::verify(&mut proposal, check.as_ref(), max_retries)
    };
    let mut report = serde_json::to_value(proposal)
        .map_err(|e| MxcError::backend_error(format!("cannot serialize config proposal: {e}")))?;
    report["verification"] = verification;
    let mut out = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, &report)
        .map_err(|e| MxcError::backend_error(format!("cannot write config proposal: {e}")))?;
    writeln!(out)
        .map_err(|e| MxcError::backend_error(format!("cannot write config proposal: {e}")))?;
    exit_code
}
