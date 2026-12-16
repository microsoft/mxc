// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mxc_sdk::learning_mode_core::DenialsDocument;
use mxc_sdk::mxc_common::filesystem_canonical::{canonicalize_path, PathCanonical};
use mxc_sdk::mxc_common::mxc_error::MxcError;
use mxc_sdk::mxc_common::script_runner::emit_warning_envelopes;
use mxc_sdk::process_container_common::config_generation::{
    next_refinement, validate_capture, ConfigProposal, Refinement, Trial,
};
use serde::Serialize;
use serde_json::{json, Value};
use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

use super::{audit, read_denials};

type Result<T> = std::result::Result<T, MxcError>;

fn io_error(context: &'static str) -> impl FnOnce(io::Error) -> MxcError {
    move |e| MxcError::backend_error(format!("{context}: {e}"))
}

pub(super) struct HostCheck {
    script: PathBuf,
    // Keep the selected script read-only and non-replaceable across workload runs.
    _file: File,
}

impl HostCheck {
    pub(super) fn open(path: &str) -> Result<Self> {
        let PathCanonical::Canonical(path) = canonicalize_path(path) else {
            return Err(MxcError::malformed_request("cannot resolve --check script"));
        };
        let script = PathBuf::from(path);
        if !script
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("ps1"))
        {
            return Err(MxcError::malformed_request(
                "--check requires a .ps1 script",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(&script)
            .map_err(|e| MxcError::malformed_request(format!("cannot open --check script: {e}")))?;
        Ok(Self {
            script,
            _file: file,
        })
    }

    fn run(&self, dir: &Path) -> Result<i32> {
        let log = File::create_new(dir.join("check.log")).map_err(io_error("create check log"))?;
        let powershell = mxc_sdk::mxc_common::system_dir::system_directory()
            .join(r"WindowsPowerShell\v1.0\powershell.exe");
        eprintln!(
            "[generate-config] Running the explicitly supplied check on the host: {:?}",
            self.script
        );
        Command::new(powershell)
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-File"])
            .arg(&self.script)
            .env("MXC_WORKLOAD_STDOUT", dir.join("stdout.log"))
            .env("MXC_WORKLOAD_STDERR", dir.join("stderr.log"))
            .stdin(Stdio::null())
            .stdout(
                log.try_clone()
                    .map_err(io_error("duplicate check log handle"))?,
            )
            .stderr(log)
            .status()
            .map_err(io_error("launch host PowerShell check"))?
            .code()
            .ok_or_else(|| MxcError::backend_error("host PowerShell check returned no exit code"))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Attempt {
    workload_exit_code: i32,
    check_exit_code: Option<i32>,
    output_directory: PathBuf,
    denials_path: PathBuf,
    trial: Option<Trial>,
}

impl Attempt {
    fn code(&self) -> i32 {
        self.check_exit_code.unwrap_or(self.workload_exit_code)
    }

    fn failure_diagnostic(&self) -> Result<String> {
        let name = if self.check_exit_code.is_some() {
            "check.log"
        } else {
            "stderr.log"
        };
        let mut bytes = Vec::new();
        File::open(self.output_directory.join(name))
            .and_then(|f| f.take(256 * 1024).read_to_end(&mut bytes))
            .map_err(io_error("read failed attempt diagnostics"))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn save_stream(mut stream: impl Read, mut file: File) -> io::Result<()> {
    const LIMIT: u64 = 8 * 1024 * 1024;
    io::copy(&mut (&mut stream).take(LIMIT), &mut file)?;
    if io::copy(&mut stream, &mut io::sink())? != 0 {
        return Err(io::Error::other(
            "workload output exceeded 8 MiB per stream; cannot verify incomplete output",
        ));
    }
    Ok(())
}

fn enforced_attempt(
    candidate: &Value,
    test_command: Option<&str>,
    check: Option<&HostCheck>,
    trial: Option<Trial>,
) -> Result<(Attempt, u32, DenialsDocument)> {
    let dir = tempfile::Builder::new()
        .prefix("mxc-verify-")
        .tempdir()
        .map_err(io_error("create verification directory"))?
        .keep();
    eprintln!(
        "[generate-config] Testing under enforcement; attempt outputs: {}",
        dir.display()
    );
    let stdout_log =
        File::create_new(dir.join("stdout.log")).map_err(io_error("create stdout log"))?;
    let stderr_log =
        File::create_new(dir.join("stderr.log")).map_err(io_error("create stderr log"))?;
    let mut request = candidate.clone();
    if let Some(command) = test_command {
        request["process"]["commandLine"] = json!(command);
    }
    // Use the normal parser to inject deny-and-record; never copy the permissive request.
    let capture = &mut request["processContainer"]["captureDenials"];
    if capture["outputPath"].is_null() {
        capture["outputPath"] = json!(dir.join("denials.json"));
    }
    capture["mode"] = json!("block");
    let mut child = mxc_sdk::mxc_engine::spawn_one_shot_json(&request.to_string(), false)
        .map_err(|e| e.into_mxc_error())?;
    let pid = child.id();
    let stdout = child
        .take_stdout()
        .ok_or_else(|| MxcError::backend_error("missing workload stdout"))?;
    let stderr = child
        .take_stderr()
        .ok_or_else(|| MxcError::backend_error("missing workload stderr"))?;
    let (exit, metadata) = std::thread::scope(|s| -> Result<_> {
        let out = s.spawn(|| save_stream(stdout, stdout_log));
        let err = s.spawn(|| save_stream(stderr, stderr_log));
        let result = child.wait();
        emit_warning_envelopes(&child.warnings());
        if result.is_err() {
            for closer in [child.stdout_closer(), child.stderr_closer()]
                .into_iter()
                .flatten()
            {
                closer.close();
            }
        }
        let metadata = child.output_metadata().cloned();
        drop(child);
        for reader in [out, err] {
            reader
                .join()
                .map_err(|_| MxcError::backend_error("workload output reader panicked"))?
                .map_err(io_error("capture workload output"))?;
        }
        Ok((
            result.map_err(io_error("wait for enforced workload"))?,
            metadata,
        ))
    })?;
    let metadata =
        metadata.ok_or_else(|| MxcError::backend_error("missing enforced capture metadata"))?;
    if let Some(error) = metadata.capture_denials_error {
        return Err(MxcError::backend_error(format!(
            "enforced capture failed: {}; ETL: {}",
            error.message, error.etl_path
        )));
    }
    let capture = metadata
        .capture_denials
        .ok_or_else(|| MxcError::backend_error("missing enforced denials"))?;
    let denials_path = PathBuf::from(&capture.output_path);
    let evidence = read_denials(&denials_path)?;
    audit::validate_metadata(&capture, &evidence).map_err(MxcError::backend_error)?;
    validate_capture(&evidence)?;
    if capture.exit_code != exit {
        return Err(MxcError::backend_error(
            "enforced capture does not match the workload's exit code",
        ));
    }
    let check_exit_code = if exit == 0 {
        check.map(|c| c.run(&dir)).transpose()?
    } else {
        None
    };
    Ok((
        Attempt {
            workload_exit_code: exit,
            check_exit_code,
            output_directory: dir,
            denials_path,
            trial,
        },
        pid,
        evidence,
    ))
}

fn approve_registry(trial: &Trial) -> Result<bool> {
    Ok(super::confirm_at_terminal(&format!(
        "[generate-config] Failed lookup {:?}: registryRead permits registry reads beyond this key. Include it in the remaining enforced attempts and keep it only if verification passes? [y/N]",
        trial.resource
    ))?.unwrap_or(false))
}

pub(super) fn verify(
    proposal: &mut ConfigProposal,
    test_command: Option<&str>,
    check: Option<&HostCheck>,
    max_retries: u32,
    max_minimize_runs: u32,
) -> (Value, Result<i32>) {
    let mut attempts = Vec::new();
    let (mut verification, mut code) =
        match run_trials(proposal, test_command, check, max_retries, &mut attempts) {
            Ok((result, code)) => (result, Ok(code)),
            Err(error) => (json!({}), Err(error)),
        };
    if let Ok(0) = code {
        let mut removals = Vec::new();
        let mut removed = 0;
        let result = proposal.minimize(
            attempts.iter().filter_map(|a| a.trial.as_ref()),
            max_minimize_runs,
            |candidate, omitted| {
                eprintln!(
                    "[generate-config] Checking whether the test passes without {} generated permission(s).",
                    omitted.len()
                );
                let (attempt, _, _) = enforced_attempt(candidate, test_command, check, None)?;
                let accepted = attempt.code() == 0;
                if accepted {
                    removed += omitted.len();
                }
                let mut removal = json!(attempt);
                removal["omitted"] = json!(omitted);
                removal["accepted"] = json!(accepted);
                removals.push(removal);
                Ok(accepted)
            },
        );
        verification["minimization"] = json!({
            "maxRuns": max_minimize_runs,
            "removedGrants": removed,
            "attempts": removals,
        });
        verification["minimization"]["status"] = match &result {
            Ok(status) => json!(status),
            Err(_) => json!("error"),
        };
        code = result.map(|_| 0);
    }
    if let Err(error) = &code {
        verification["status"] = json!("error");
        verification["error"] = json!({"code":error.code.as_str(), "message":error.message});
    }
    verification["maxRetries"] = json!(max_retries);
    verification["attempts"] = json!(attempts);
    verification["criterion"] = json!(if check.is_some() {
        "workloadAndHostCheck"
    } else {
        "workloadExitCode"
    });
    (verification, code)
}

fn run_trials(
    proposal: &mut ConfigProposal,
    test_command: Option<&str>,
    check: Option<&HostCheck>,
    mut retries_left: u32,
    attempts: &mut Vec<Attempt>,
) -> Result<(Value, i32)> {
    let mut candidate = proposal.candidate.clone();
    let mut trial = None;
    loop {
        let (attempt, pid, evidence) = enforced_attempt(&candidate, test_command, check, trial)?;
        let code = attempt.code();
        let from_check = attempt.check_exit_code.is_some();
        let diagnostic = (code != 0 && retries_left > 0).then(|| attempt.failure_diagnostic());
        attempts.push(attempt);
        if code == 0 {
            if attempts.len() == 1 {
                return Ok((json!({"status":"passed"}), 0));
            }
            proposal.candidate = candidate;
            return Ok((json!({"status":"passed","reason":"trialAccepted"}), 0));
        }
        let failed = |reason: &str| Ok((json!({"status":"failed","reason":reason}), code));
        let Some(diagnostic) = diagnostic else {
            return failed("retryLimitReached");
        };
        let next = match next_refinement(
            &proposal.observations,
            &candidate,
            &evidence,
            pid,
            &diagnostic?,
            from_check,
            attempts.iter().filter_map(|a| a.trial.as_ref()),
        )? {
            Refinement::Try(next) => next,
            Refinement::NoMatch => return failed("noCorrelatedGrant"),
            Refinement::RepeatedFailure => return failed("repeatedFailure"),
            Refinement::Ambiguous => return failed("ambiguousFailure"),
        };
        if next.requires_approval() && !approve_registry(&next)? {
            return Ok((
                json!({"status":"failed","reason":"registryReadNotApproved","suggestion":next}),
                code,
            ));
        }
        candidate = next.apply(&candidate)?;
        trial = Some(next);
        retries_left -= 1;
    }
}
