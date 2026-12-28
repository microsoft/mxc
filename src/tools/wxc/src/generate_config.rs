// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{absolute, Path, PathBuf};

use mxc_sdk::learning_mode_core::{
    write_paired_output_files, DenialsDocument, ExistingOutputPolicy,
};
use mxc_sdk::mxc_common::cmdline::{cmdline_from_argv_for_context, CommandLineContext};
use mxc_sdk::mxc_common::models::ExecutionRequest;
use mxc_sdk::mxc_common::mxc_error::MxcError;
use mxc_sdk::mxc_common::script_runner::emit_warning_envelopes;
use mxc_sdk::process_container_common::config_generation::{
    prepare_baseline, ConfigProposal, Observation,
};
use serde::Serialize;
use serde_json::{json, Value};

use super::audit;
mod verify;

fn ask_yes_no(prompt: &str, mut input: impl BufRead, mut output: impl Write) -> io::Result<bool> {
    write!(output, "{prompt} ")?;
    output.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    let answer = answer.trim();
    Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"))
}

fn confirm_at_terminal(prompt: &str) -> Result<Option<bool>, MxcError> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Ok(None);
    }
    ask_yes_no(prompt, io::stdin().lock(), io::stderr().lock())
        .map(Some)
        .map_err(|e| MxcError::backend_error(format!("cannot obtain confirmation: {e}")))
}

fn confirm_capture() -> Result<(), MxcError> {
    let prompt = "MXC will run this test once with sandbox restrictions relaxed, then rerun it under the generated policy. The first run may read or change files the policy would block. Continue? [y/N]";
    match confirm_at_terminal(prompt)? {
        Some(true) => Ok(()),
        Some(false) => Err(MxcError::policy_validation(
            "permissive run declined; no workload was started",
        )),
        None => Err(MxcError::policy_validation(
            "permissive run requires confirmation in an interactive terminal (stdin and stderr); no workload was started",
        )),
    }
}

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
) -> Result<(DenialsDocument, PathBuf), MxcError> {
    if request.policy.capture_denials.is_some() {
        return Err(MxcError::policy_validation(
            "live generation manages captureDenials; remove it from the supplied baseline",
        ));
    }
    confirm_capture()?;
    let (context, _) =
        audit::prepare_request(&mut request, None).map_err(MxcError::backend_error)?;
    if default_baseline {
        eprintln!(
            "[generate-config] No baseline supplied; using the default deny-by-default baseline."
        );
    }
    eprintln!("[generate-config] WARNING: running the workload once in permissive audit mode; denied accesses may be allowed.");

    // Piped execution closes stdin and drains both output streams during wait. Only the
    // summary, never workload-controlled text, is written to the CLI's stdout.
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
    Ok((capture, context.log_dir))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GenerationReport<'a> {
    baseline_source: &'static str,
    denials_path: &'a Path,
    candidate_path: &'a Path,
    observations: &'a [Observation],
    verification: &'a Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GenerationSummary {
    status: &'static str,
    policy_path: Option<PathBuf>,
    report_path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'static str>,
}

fn write_json(mut writer: impl Write, value: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut writer, value)?;
    writeln!(writer)
}

fn save_result(
    directory: &Path,
    denials: &Path,
    proposal: &ConfigProposal,
    verification: &Value,
) -> Result<GenerationSummary, MxcError> {
    let (status, message) = match verification["status"].as_str() {
        Some("passed") => ("passed", None),
        Some("notRun") if verification["reason"] == "proposalOnly" => (
            "notRun",
            Some("No tests were run. See the report for the proposed configuration."),
        ),
        Some("notRun") if verification["reason"] == "auditFailed" => (
            "failed",
            Some("The test failed with restrictions relaxed. No policy was verified."),
        ),
        Some("failed") => (
            "failed",
            Some("Unable to generate a policy that passes the test suite."),
        ),
        Some("error") => (
            "failed",
            Some("MXC could not finish verification. See the report for details."),
        ),
        _ => return Err(MxcError::backend_error("unknown verification result")),
    };
    let directory = absolute(directory).map_err(|e| {
        MxcError::backend_error(format!("cannot resolve generation directory: {e}"))
    })?;
    let denials_path = absolute(denials)
        .map_err(|e| MxcError::backend_error(format!("cannot resolve denials path: {e}")))?;
    let passed = status == "passed";
    let candidate_path = directory.join(if passed {
        "policy.json"
    } else {
        "proposal.json"
    });
    let report_path = directory.join("report.json");
    let report = GenerationReport {
        baseline_source: proposal.baseline_source,
        denials_path: &denials_path,
        candidate_path: &candidate_path,
        observations: &proposal.observations,
        verification,
    };
    std::fs::create_dir_all(&directory).map_err(|e| {
        MxcError::backend_error(format!("cannot create {}: {e}", directory.display()))
    })?;
    write_paired_output_files(
        "config generation",
        &candidate_path,
        &report_path,
        ExistingOutputPolicy::CreateNew,
        |writer| write_json(writer, &proposal.candidate),
        |writer| write_json(writer, &report),
    )
    .map_err(|e| MxcError::backend_error(format!("cannot save generation results: {e}")))?;
    Ok(GenerationSummary {
        status,
        policy_path: passed.then_some(candidate_path),
        report_path,
        message,
    })
}

pub(super) fn run(path: Option<&str>, cli: &super::Cli) -> Result<i32, MxcError> {
    if path.is_none() {
        if cli.proposal_only || cli.check.is_some() {
            return Err(MxcError::malformed_request(
                "--proposal-only and --check require saved denials; live generation runs the test under enforcement and uses its exit code",
            ));
        }
        let Some(program) = cli.command.first().filter(|s| !s.trim().is_empty()) else {
            return Err(MxcError::malformed_request(
                "live generation requires a runnable test command after --",
            ));
        };
        if Path::new(program)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("ps1"))
        {
            return Err(MxcError::malformed_request(
                "a .ps1 is not an executable; use -- powershell.exe -NoProfile -NonInteractive -File <script path>",
            ));
        }
    }
    let baseline = cli
        .config
        .as_deref()
        .map(|path| read_json(Path::new(path), 8 * 1024 * 1024))
        .transpose()?;
    // A supplied baseline keeps its production command. Only test launches override it.
    let test_override = if path.is_none() && baseline.is_some() {
        Some(
            cmdline_from_argv_for_context(&cli.command, CommandLineContext::WindowsCreateProcess)
                .map_err(|e| MxcError::malformed_request(e.to_string()))?,
        )
    } else {
        None
    };
    let baseline_argv = if test_override.is_some() {
        &[][..]
    } else {
        cli.command.as_slice()
    };
    let original = prepare_baseline(baseline.as_deref(), baseline_argv)?;
    let check = cli
        .check
        .as_deref()
        .map(verify::HostCheck::open)
        .transpose()?;
    if !cli.proposal_only {
        if cli.max_minimize_runs > 0 {
            eprintln!(
                "[generate-config] After a pass, MXC may run the test up to {} more times under enforcement to remove unnecessary permissions.",
                cli.max_minimize_runs
            );
        }
        super::install_executor_ctrl_handler().map_err(|e| {
            MxcError::backend_error(format!(
                "cannot install executor console-control handler: {e}"
            ))
        })?;
    }
    let (capture, directory) = match path {
        Some(path) => (read_denials(Path::new(path))?, audit::default_log_dir()),
        None => {
            let mut request = original.request_for_capture()?;
            if let Some(command) = &test_override {
                request.script_code.clone_from(command);
            }
            capture_once(request, baseline.is_none())?
        }
    };
    let mut proposal = original.propose(&capture)?;
    let audit_code = if path.is_none() {
        capture.summary.exit_code
    } else {
        0
    };
    let (verification, exit_code) = if cli.proposal_only || audit_code != 0 {
        let reason = if cli.proposal_only {
            "proposalOnly"
        } else {
            "auditFailed"
        };
        (
            json!({"status":"notRun", "reason":reason, "attempts":[]}),
            Ok(audit_code),
        )
    } else {
        verify::verify(
            &mut proposal,
            test_override.as_deref(),
            check.as_ref(),
            cli.max_retries,
            cli.max_minimize_runs,
        )
    };
    let denials = path.map_or_else(|| directory.join("denials.json"), PathBuf::from);
    let summary = save_result(&directory, &denials, &proposal, &verification)?;
    write_json(io::stdout().lock(), &summary)
        .map_err(|e| MxcError::backend_error(format!("cannot write generation summary: {e}")))?;
    exit_code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_requires_an_explicit_affirmative() {
        for (input, expected) in [
            ("y\n", true),
            (" YES\r\n", true),
            ("n\n", false),
            ("\n", false),
            ("", false),
            ("maybe\n", false),
        ] {
            let mut shown = Vec::new();
            assert_eq!(
                ask_yes_no("Continue? [y/N]", input.as_bytes(), &mut shown).unwrap(),
                expected
            );
            assert_eq!(shown, b"Continue? [y/N] ");
        }
    }
}
