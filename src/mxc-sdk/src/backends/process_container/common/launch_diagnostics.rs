// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Launch validation and post-failure diagnostics.
//!
//! Before launch, [`validate_required_child_env`] rejects caller-owned
//! environment blocks that cannot satisfy the Windows process-container
//! contract. If process creation still fails, or the child exits with a
//! non-zero code immediately, the caller can invoke
//! [`diagnose_create_process_failure`] or [`diagnose_process_exit`] to check
//! for well-known conditions and produce an actionable message.
//!
//! This module keeps launch diagnostics separate from native process creation.

use std::path::Path;

use crate::learning_mode_windows::LearningModeError;
use crate::mxc_common::models::{ExecutionRequest, ScriptResponse};

/// A structured diagnostic describing *why* a sandboxed process launch failed
/// and what the user can do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchDiagnostic {
    /// Machine-readable discriminator (e.g. `"packaged_app"`,
    /// `"feature_not_enabled"`).
    pub kind: &'static str,
    /// Human-readable explanation of the failure including remediation guidance.
    pub message: String,
}

// -- Public API --------------------------------------------------------------

/// Environment variable names Windows requires to be *present* in the child's
/// environment block when creating a contained Windows process.
///
/// Determined empirically against `CreateProcessW` with
/// `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT`: with either name absent the
/// call fails `ERROR_ENVVAR_NOT_FOUND` (203) before the workload ever starts.
/// The check is presence-only and case-insensitive — an empty or nonsense value
/// satisfies it — which is the fingerprint of a name lookup rather than path
/// resolution.
///
/// MXC does not inject these into a caller-supplied environment when
/// `process.inheritDefaultEnv` is false. Such a block is validated before
/// launch; this list is also used to diagnose a bare 203 defensively.
pub const REQUIRED_CHILD_ENV_VARS: [&str; 2] = ["SYSTEMROOT", "LOCALAPPDATA"];

fn missing_required_child_env_vars(supplied_env: &[String]) -> Vec<&'static str> {
    REQUIRED_CHILD_ENV_VARS
        .iter()
        .copied()
        .filter(|required| {
            !supplied_env.iter().any(|entry| {
                entry
                    .split_once('=')
                    .is_some_and(|(key, _)| key.eq_ignore_ascii_case(required))
            })
        })
        .collect()
}

fn missing_required_env_diagnostic(supplied_env: &[String]) -> Option<LaunchDiagnostic> {
    let missing = missing_required_child_env_vars(supplied_env);
    if missing.is_empty() {
        return None;
    }

    let described = if supplied_env.is_empty() {
        "an empty environment".to_string()
    } else {
        format!("an environment of {} variable(s)", supplied_env.len())
    };

    Some(LaunchDiagnostic {
        kind: "missing_required_env",
        message: format!(
            "The supplied `process.env` cannot launch a Windows process container because it is \
             missing the required variable(s): {}. MXC uses your `process.env` ({described}) \
             verbatim when `process.inheritDefaultEnv` is false. Set \
             `process.inheritDefaultEnv` to true to layer these entries on the default user \
             environment. Alternatively, add the missing variable(s) to `process.env` — any \
             value will do because the Windows requirement is presence-only — or omit \
             `process.env` entirely to use the default user environment.",
            missing.join(", ")
        ),
    })
}

/// Reject a caller-owned environment block that omits variables required by
/// Windows process-container launch APIs.
///
/// An omitted environment and `process.inheritDefaultEnv = true` are valid
/// because MXC supplies the default user environment in those cases.
pub fn validate_required_child_env(request: &ExecutionRequest) -> Result<(), ScriptResponse> {
    if request.inherit_default_env {
        return Ok(());
    }
    let Some(supplied_env) = request.env.as_deref() else {
        return Ok(());
    };
    let Some(diagnostic) = missing_required_env_diagnostic(supplied_env) else {
        return Ok(());
    };

    Err(ScriptResponse::rejected(&diagnostic.message))
}

/// Diagnose `ERROR_ENVVAR_NOT_FOUND` from a contained-process launch.
///
/// `supplied_env` is the caller's `process.env` — `None` when they supplied
/// none, in which case MXC built the block itself and a missing variable is not
/// the caller's doing, so no diagnostic is produced.
///
/// Returns `None` unless the error is 203 *and* a caller-supplied block is
/// missing at least one of [`REQUIRED_CHILD_ENV_VARS`]; the generic
/// [`diagnose_create_process_failure`] handles every other case.
pub fn diagnose_missing_required_env(
    win32_error: u32,
    supplied_env: Option<&[String]>,
) -> Option<LaunchDiagnostic> {
    if win32_error != ERROR_ENVVAR_NOT_FOUND.0 {
        return None;
    }
    let supplied = supplied_env?;
    missing_required_env_diagnostic(supplied)
}

/// Diagnose a failed process launch. Inspects the Win32 error code and the command line to identify known
/// failure conditions.
///
/// Always returns a `LaunchDiagnostic` -- if no specific heuristic matches,
/// a generic message is produced from the raw error code.
pub fn diagnose_create_process_failure(win32_error: u32, command_line: &str) -> LaunchDiagnostic {
    if win32_error == ERROR_ACCESS_DISABLED_BY_POLICY.0 {
        return LaunchDiagnostic {
            kind: "launch_blocked_by_policy",
            message:
                "Windows blocked the sandboxed process launch because of an IT-managed policy rule \
                      (ERROR_ACCESS_DISABLED_BY_POLICY, 1260). Contact your system administrator \
                      to allow the target executable to run in an MXC sandbox."
                    .to_string(),
        };
    }

    // Check for feature-not-enabled (velocity keys).
    if win32_error == ERROR_CALL_NOT_IMPLEMENTED.0 || win32_error == E_NOTIMPL.0 as u32 {
        return diagnose_api_not_implemented();
    }

    // Resolve the exe from the command line for further heuristics.
    let bare_exe = Path::new(extract_exe_from_command_line(command_line));
    let resolved_exe = resolve_exe_on_path(bare_exe);

    if let Some(diag) = check_exe_heuristics(command_line, &resolved_exe, None, true) {
        return diag;
    }

    // Generic fallback.
    LaunchDiagnostic {
        kind: "create_process_failed",
        message: format!(
            "CreateProcessW failed with error code {win32_error} (0x{win32_error:08X})."
        ),
    }
}

pub(crate) fn security_environment_failure_message(
    error: &LearningModeError,
    capture: bool,
) -> String {
    let prefix = if capture {
        "captureDenials: failed to start learning-mode capture"
    } else {
        "failed to create the process security environment"
    };
    let mut message = format!("{prefix}: {error}");
    if matches!(
        error,
        LearningModeError::HResultCall {
            function: "CreateProcessSecurityEnvironment",
            code,
        } if *code == ERROR_ACCESS_DISABLED_BY_POLICY.to_hresult().0
    ) {
        message.push_str(
            ". Windows blocked creation of the requested sandbox because of an IT-managed \
             policy rule (ERROR_ACCESS_DISABLED_BY_POLICY, 1260). Review the requested sandbox \
             permissions or contact your system administrator.",
        );
    }
    message
}

/// Diagnose a process that launched successfully but exited with a non-zero
/// code. Returns `None` when no recognized condition matches.
///
/// `ui_disabled` is the request's `ui.disable` value. When it is already
/// false, a DLL initialization failure is not the Win32k mitigation.
pub fn diagnose_process_exit(
    command_line: &str,
    exit_code: u32,
    ui_disabled: bool,
) -> Option<LaunchDiagnostic> {
    let bare_exe = Path::new(extract_exe_from_command_line(command_line));
    let resolved_exe = resolve_exe_on_path(bare_exe);
    check_exe_heuristics(command_line, &resolved_exe, Some(exit_code), ui_disabled)
}

// -- Constants ---------------------------------------------------------------

/// Velocity key IDs required by the BaseContainer feature.
const REQUIRED_VELOCITY_KEYS: &[(u32, &str)] = &[
    (61389575, "BaseContainer core"),
    (61155944, "BaseContainer sandbox spec"),
];

// `ERROR_CALL_NOT_IMPLEMENTED`, `E_NOTIMPL`, and `STATUS_DLL_INIT_FAILED`
// are re-exported from the `windows` crate. Comparisons against them
// flow through `u32`, which matches the existing public surface of
// this module (`diagnose_create_process_failure` takes `u32`).
use windows::Win32::Foundation::{
    ERROR_ACCESS_DISABLED_BY_POLICY, ERROR_CALL_NOT_IMPLEMENTED, ERROR_ENVVAR_NOT_FOUND, E_NOTIMPL,
    STATUS_DLL_INIT_FAILED,
};

// -- Internal heuristics -----------------------------------------------------

/// Checks for packaged applications and DLL initialization failures.
fn check_exe_heuristics(
    command_line: &str,
    exe_path: &Path,
    exit_code: Option<u32>,
    ui_disabled: bool,
) -> Option<LaunchDiagnostic> {
    if is_packaged_app(exe_path) {
        return Some(LaunchDiagnostic {
            kind: "packaged_app",
            message: format!(
                "The target executable '{}' appears to be a packaged (MSIX) app. \
                 Packaged apps cannot be launched inside a sandboxed container. \
                 Uninstall the packaged version and install an unpackaged build.",
                exe_path.display()
            ),
        });
    }

    if exit_code == Some(STATUS_DLL_INIT_FAILED.0 as u32) {
        if command_looks_like_msys_or_cygwin(command_line, exe_path) {
            return Some(msys_namespace_dll_init_diagnostic(ui_disabled));
        }
        if !ui_disabled {
            return Some(ui_already_enabled_dll_init_diagnostic());
        }
        return Some(ui_required_dll_init_diagnostic());
    }

    None
}

/// Stock MSYS2 and Cygwin runtimes may create their session directory with an
/// absolute NT path. A path match is not proof that this exit was that denial.
fn command_looks_like_msys_or_cygwin(command_line: &str, exe_path: &Path) -> bool {
    // Arguments can name an MSYS tree without the program itself being one.
    // Classify the executable path only.
    let exe_from_command = extract_exe_from_command_line(command_line).to_ascii_lowercase();
    let resolved = exe_path.to_string_lossy().to_ascii_lowercase();
    let combined = format!("{exe_from_command}\n{resolved}");
    // Native toolchains live under MSYS and Git Bash trees. Their DLL init
    // failure is not the runtime's object-namespace check.
    const NATIVE_TOOLCHAIN: &[&str] = &[
        "\\ucrt64\\",
        "/ucrt64/",
        "\\mingw32\\",
        "\\mingw64\\",
        "/mingw32/",
        "/mingw64/",
        "\\clang64\\",
        "\\clangarm64\\",
        "/clang64/",
        "/clangarm64/",
        "busybox",
        "system32",
        "syswow64",
        "sysnative",
    ];
    if NATIVE_TOOLCHAIN
        .iter()
        .any(|marker| combined.contains(marker))
    {
        return false;
    }
    const MARKERS: &[&str] = &[
        "msys",
        "cygwin",
        "git-bash",
        "\\git\\bin\\",
        "\\git\\usr\\",
        "/git/bin/",
        "/git/usr/",
        "\\usr\\bin\\",
        "/usr/bin/",
    ];
    if MARKERS.iter().any(|marker| combined.contains(marker)) {
        return true;
    }

    let name = exe_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "bash" | "bash.exe" | "mintty" | "mintty.exe" | "dash" | "dash.exe"
    )
}

fn msys_namespace_dll_init_diagnostic(ui_disabled: bool) -> LaunchDiagnostic {
    let mut message = "The target executable exited with STATUS_DLL_INIT_FAILED (0xC0000142). \
         This command looks like an MSYS2 or Cygwin program, such as Git Bash. \
         If its output reports NtCreateDirectoryObject on \\BaseNamedObjects denied, \
         the runtime could not create its session directory in the global object \
         namespace, and enabling UI access does not fix that case."
        .to_string();
    if ui_disabled {
        message.push_str(
            " If there is no such message, the Win32k system-call mitigation is still \
             a possible cause: set `ui.disable` to false in the JSON config, or set \
             `UiPolicy.disable` to false (`UiPolicy.Disable` in .NET).",
        );
    } else {
        message.push_str(
            " UI access is already enabled (`ui.disable` is false), so this is not the \
             Win32k system-call disable mitigation.",
        );
    }
    LaunchDiagnostic {
        kind: "dll_init_failed_msys_namespace",
        message,
    }
}

fn ui_already_enabled_dll_init_diagnostic() -> LaunchDiagnostic {
    LaunchDiagnostic {
        kind: "dll_init_failed",
        message: "The target executable exited with STATUS_DLL_INIT_FAILED (0xC0000142). \
                  UI access is already enabled (`ui.disable` is false), so this is not the \
                  Win32k system-call disable mitigation. A DLL failed during its own \
                  initialization."
            .to_string(),
    }
}

fn ui_required_dll_init_diagnostic() -> LaunchDiagnostic {
    LaunchDiagnostic {
        kind: "dll_init_failed_ui_required",
        message: "The target executable exited with STATUS_DLL_INIT_FAILED (0xC0000142). \
                  This often means the sandbox is blocking Win32k system calls \
                  (UI subsystem access), which is often required to initialize. \
                  Enable UI access in your sandbox policy: set `ui.disable` to false \
                  in the JSON config, or set `UiPolicy.disable` to false \
                  (`UiPolicy.Disable` in .NET)."
            .to_string(),
    }
}

/// Produces a diagnostic when the API returns E_NOTIMPL/ERROR_CALL_NOT_IMPLEMENTED,
/// indicating the feature is gated behind velocity keys.
fn diagnose_api_not_implemented() -> LaunchDiagnostic {
    diagnose_api_not_implemented_with(&check_velocity_keys())
}

fn diagnose_api_not_implemented_with(key_status: &[(u32, bool)]) -> LaunchDiagnostic {
    let mut message = "The native PSEC process-launch API returned E_NOTIMPL or \
        ERROR_CALL_NOT_IMPLEMENTED. The process security environment feature is not enabled \
        on this OS build. Windows ProcessContainer requires native PSEC support and cannot \
        run this request. Use a host with PSEC enabled."
        .to_string();
    let disabled: Vec<String> = key_status
        .iter()
        .filter(|(_, enabled)| !enabled)
        .map(|(id, _)| id.to_string())
        .collect();
    if !disabled.is_empty() {
        message.push_str(&format!(
            " Disabled feature flags: {}.",
            disabled.join(", ")
        ));
    }

    LaunchDiagnostic {
        kind: "feature_not_enabled",
        message,
    }
}

/// Query the Windows Feature Store registry to check whether each required
/// velocity key is enabled. Returns a list of `(key_id, is_enabled)` pairs.
/// Returns an empty vec if the registry cannot be read.
fn check_velocity_keys() -> Vec<(u32, bool)> {
    #[cfg(target_os = "windows")]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;

        let mut results = Vec::new();
        for &(key_id, _label) in REQUIRED_VELOCITY_KEYS {
            let enabled = [4u32, 8].iter().any(|priority| {
                let path = format!(
                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\FeatureManagement\Overrides\{}\{}",
                    priority, key_id
                );
                if let Ok(reg_key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(&path) {
                    if let Ok(state) = reg_key.get_value::<u32, _>("EnabledState") {
                        return state == 2;
                    }
                }
                false
            });
            results.push((key_id, enabled));
        }
        results
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

/// Attempt to resolve a potentially bare executable name (e.g. `pwsh.exe`)
/// to its full path by searching the system PATH. Returns the original path
/// if resolution fails or the input is already absolute.
///
/// On Windows, a name with no extension is the `name.exe` CreateProcess
/// searches for. The literal name is only a fallback.
pub fn resolve_exe_on_path(exe: &Path) -> std::path::PathBuf {
    if exe.is_absolute() {
        return exe.to_path_buf();
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return exe.to_path_buf();
    };
    resolve_exe_in_directories(exe, std::env::split_paths(&path_var))
        .unwrap_or_else(|| exe.to_path_buf())
}

fn resolve_exe_in_directories(
    exe: &Path,
    dirs: impl Iterator<Item = std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    let mut names = Vec::with_capacity(2);
    if exe.extension().is_none() {
        let mut with_exe = exe.as_os_str().to_owned();
        with_exe.push(".exe");
        names.push(std::path::PathBuf::from(with_exe));
    }
    names.push(exe.to_path_buf());
    for dir in dirs {
        for name in &names {
            let candidate = dir.join(name);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Extract the executable path from a command line string.
///
/// Handles both quoted paths (`"C:\Program Files\...\pwsh.exe" -args`) and
/// unquoted paths (`pwsh.exe -args`). Strips surrounding quotes if present.
pub fn extract_exe_from_command_line(command_line: &str) -> &str {
    let trimmed = command_line.trim();
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        match after_quote.find('"') {
            Some(end) => &after_quote[..end],
            None => trimmed.split_whitespace().next().unwrap_or(""),
        }
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    }
}

// -- Internal detection helpers ----------------------------------------------

fn is_packaged_app(exe_path: &Path) -> bool {
    let normalized = exe_path.to_string_lossy().to_lowercase();
    normalized.contains("\\windowsapps\\") || normalized.contains("/windowsapps/")
}

// -- Tests -------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mxc_common::models::FailurePhase;

    // -- diagnose_missing_required_env tests --

    fn env(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn missing_required_env_names_the_absent_variables() {
        let supplied = env(&["PATH=C:\\Windows"]);
        let diag = diagnose_missing_required_env(ERROR_ENVVAR_NOT_FOUND.0, Some(&supplied))
            .expect("203 with a sparse caller env must produce a diagnostic");

        assert_eq!(diag.kind, "missing_required_env");
        assert!(diag.message.contains("SYSTEMROOT"));
        assert!(diag.message.contains("LOCALAPPDATA"));
        assert!(diag.message.contains("supplied `process.env`"));
        assert!(diag.message.contains("verbatim"));
        assert!(diag.message.contains("1 variable(s)"));
        assert!(diag
            .message
            .contains("Set `process.inheritDefaultEnv` to true"));
    }

    #[test]
    fn missing_required_env_reports_only_what_is_absent() {
        let supplied = env(&["SystemRoot=C:\\Windows"]);
        let diag =
            diagnose_missing_required_env(ERROR_ENVVAR_NOT_FOUND.0, Some(&supplied)).unwrap();

        // Presence is case-insensitive, so SystemRoot satisfies SYSTEMROOT.
        assert!(!diag.message.contains("SYSTEMROOT"));
        assert!(diag.message.contains("LOCALAPPDATA"));
    }

    #[test]
    fn missing_required_env_describes_an_explicitly_empty_environment() {
        let diag = diagnose_missing_required_env(ERROR_ENVVAR_NOT_FOUND.0, Some(&[])).unwrap();
        assert!(diag.message.contains("an empty environment"));
    }

    #[test]
    fn missing_required_env_ignores_other_error_codes() {
        let supplied = env(&["PATH=C:\\Windows"]);
        assert!(diagnose_missing_required_env(5, Some(&supplied)).is_none());
    }

    #[test]
    fn missing_required_env_ignores_a_caller_supplied_complete_environment() {
        // 203 with both names present is not the sparse-env failure; let the
        // generic diagnostic describe it rather than emitting a wrong cause.
        let supplied = env(&[
            "SYSTEMROOT=C:\\Windows",
            "LOCALAPPDATA=C:\\Users\\u\\AppData\\Local",
        ]);
        assert!(diagnose_missing_required_env(ERROR_ENVVAR_NOT_FOUND.0, Some(&supplied)).is_none());
    }

    #[test]
    fn missing_required_env_ignores_a_block_mxc_built_itself() {
        // `None` means the caller supplied no environment, so MXC built the
        // block; a 203 there is not something the caller can fix in config.
        assert!(diagnose_missing_required_env(ERROR_ENVVAR_NOT_FOUND.0, None).is_none());
    }

    #[test]
    fn validation_rejects_a_sparse_verbatim_environment() {
        let request = ExecutionRequest {
            env: Some(env(&["PATH=C:\\Windows"])),
            ..Default::default()
        };

        let error = validate_required_child_env(&request)
            .expect_err("a sparse verbatim environment must be rejected");
        assert_eq!(error.failure_phase, FailurePhase::Rejected);
        assert!(error.error_message.contains("SYSTEMROOT"));
        assert!(error.error_message.contains("LOCALAPPDATA"));
    }

    #[test]
    fn validation_accepts_a_complete_verbatim_environment_case_insensitively() {
        let request = ExecutionRequest {
            env: Some(env(&[
                "systemroot=C:\\Windows",
                "LocalAppData=C:\\Users\\u\\AppData\\Local",
            ])),
            ..Default::default()
        };

        assert!(validate_required_child_env(&request).is_ok());
    }

    #[test]
    fn validation_accepts_an_inherited_sparse_environment() {
        let request = ExecutionRequest {
            env: Some(env(&["MYVAR=hello"])),
            inherit_default_env: true,
            ..Default::default()
        };

        assert!(validate_required_child_env(&request).is_ok());
    }

    #[test]
    fn validation_accepts_an_omitted_environment() {
        assert!(validate_required_child_env(&ExecutionRequest::default()).is_ok());
    }

    #[test]
    fn validation_rejects_an_empty_caller_environment() {
        let request = ExecutionRequest {
            env: Some(Vec::new()),
            ..Default::default()
        };

        assert!(
            validate_required_child_env(&request).is_err(),
            "an empty caller-owned block omits the required variables"
        );
    }

    // -- diagnose_create_process_failure tests --

    #[test]
    fn api_not_implemented_triggers_feature_diagnostic() {
        let diag = diagnose_create_process_failure(ERROR_CALL_NOT_IMPLEMENTED.0, "pwsh.exe");
        assert_eq!(diag.kind, "feature_not_enabled");
        assert!(diag
            .message
            .contains("process security environment feature is not enabled"));
    }

    #[test]
    fn e_notimpl_triggers_feature_diagnostic() {
        let diag = diagnose_create_process_failure(E_NOTIMPL.0 as u32, "pwsh.exe");
        assert_eq!(diag.kind, "feature_not_enabled");
    }

    #[test]
    fn native_feature_guidance_requires_psec_and_lists_disabled_flags() {
        for key_status in [
            &[][..],
            &[(61389575, true), (61155944, true)],
            &[(61389575, false), (61155944, true)],
        ] {
            let diag = diagnose_api_not_implemented_with(key_status);
            assert_eq!(diag.kind, "feature_not_enabled");
            assert!(diag.message.contains("requires native PSEC support"));
            assert!(diag.message.contains("cannot run this request"));
            assert_eq!(
                diag.message.contains("Disabled feature flags: 61389575"),
                key_status.iter().any(|(_, enabled)| !enabled)
            );
        }
    }

    #[test]
    fn policy_block_takes_priority_over_executable_heuristics() {
        let diag = diagnose_create_process_failure(
            ERROR_ACCESS_DISABLED_BY_POLICY.0,
            r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoProfile"#,
        );
        assert_eq!(diag.kind, "launch_blocked_by_policy");
        assert!(diag.message.contains("IT-managed"));
        assert!(diag.message.contains("1260"));
        assert!(diag.message.contains("system administrator"));
        assert!(!diag.message.contains("readonlyPaths"));
    }

    #[test]
    fn policy_block_at_environment_creation_has_automatic_guidance() {
        let function = "CreateProcessSecurityEnvironment";
        for capture in [false, true] {
            let error = LearningModeError::HResultCall {
                function,
                code: ERROR_ACCESS_DISABLED_BY_POLICY.to_hresult().0,
            };
            let message = security_environment_failure_message(&error, capture);
            assert!(message.contains("IT-managed policy rule"));
            assert!(message.contains("requested sandbox permissions"));
            assert!(message.contains("system administrator"));
            assert!(message.contains(&ERROR_ACCESS_DISABLED_BY_POLICY.0.to_string()));
            assert!(message.contains(&format!(
                "0x{:08X}",
                ERROR_ACCESS_DISABLED_BY_POLICY.to_hresult().0 as u32
            )));
            assert!(message.contains(function));
            assert_eq!(message.starts_with("captureDenials:"), capture);
            assert!(!message.contains("target executable"));
        }
    }

    #[test]
    fn unrelated_environment_and_trace_errors_keep_their_message() {
        for (function, code) in [
            (
                "CreateProcessSecurityEnvironment",
                windows::Win32::Foundation::E_ACCESSDENIED.0,
            ),
            ("CreateProcessSecurityEnvironment", E_NOTIMPL.0),
            (
                "CreateProcessSecurityEnvironment",
                ERROR_ACCESS_DISABLED_BY_POLICY.0 as i32,
            ),
            (
                "GetLastProcessSecurityEnvironmentPolicyResult",
                ERROR_ACCESS_DISABLED_BY_POLICY.to_hresult().0,
            ),
            (
                "StartLearningModeTrace",
                ERROR_ACCESS_DISABLED_BY_POLICY.to_hresult().0,
            ),
        ] {
            let error = LearningModeError::HResultCall { function, code };
            for capture in [false, true] {
                let prefix = if capture {
                    "captureDenials: failed to start learning-mode capture"
                } else {
                    "failed to create the process security environment"
                };
                assert_eq!(
                    security_environment_failure_message(&error, capture),
                    format!("{prefix}: {error}")
                );
            }
        }
    }

    #[test]
    fn packaged_app_detected_from_command_line() {
        let cmd =
            r#""C:\Program Files\WindowsApps\Microsoft.PowerShell_7.4.0\pwsh.exe" -NoProfile"#;
        let diag = diagnose_create_process_failure(87, cmd);
        assert_eq!(diag.kind, "packaged_app");
        assert!(diag.message.contains("packaged"));
    }

    #[test]
    fn generic_fallback_for_unknown_error() {
        let diag = diagnose_create_process_failure(5, "cmd.exe");
        assert_eq!(diag.kind, "create_process_failed");
        assert!(diag.message.contains("5"));
    }

    #[test]
    fn pwsh_creation_failure_preserves_win32_error() {
        for error in [2, 267] {
            let diag = diagnose_create_process_failure(
                error,
                r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoProfile"#,
            );
            assert_eq!(diag.kind, "create_process_failed");
            assert!(diag.message.contains(&format!("error code {error} ")));
        }
    }

    // -- diagnose_process_exit tests --

    #[test]
    fn dll_init_failed_pwsh_triggers_ui_diagnostic() {
        let diag = diagnose_process_exit(
            r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoProfile"#,
            STATUS_DLL_INIT_FAILED.0 as u32,
            true,
        );
        assert!(diag.is_some());
        let d = diag.unwrap();
        assert_eq!(d.kind, "dll_init_failed_ui_required");
        assert!(d.message.contains("STATUS_DLL_INIT_FAILED"));
        assert!(d.message.contains("UI access"));
    }

    #[test]
    fn dll_init_failed_with_ui_already_enabled_does_not_ask_to_enable_it() {
        let diag = diagnose_process_exit(
            r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoProfile"#,
            STATUS_DLL_INIT_FAILED.0 as u32,
            false,
        )
        .expect("dll init failure is a known diagnostic");
        assert_eq!(diag.kind, "dll_init_failed");
        assert!(diag.message.contains("already enabled"));
        assert!(
            !diag.message.contains("set `ui.disable` to false"),
            "UI is already enabled: {}",
            diag.message
        );
    }

    #[test]
    fn dll_init_failed_powershell_exe_triggers_ui_diagnostic() {
        let diag = diagnose_process_exit(
            r#""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe""#,
            STATUS_DLL_INIT_FAILED.0 as u32,
            true,
        );
        assert!(diag.is_some());
        assert_eq!(diag.unwrap().kind, "dll_init_failed_ui_required");
    }

    #[test]
    fn dll_init_failed_git_bash_explains_object_namespace() {
        let diag = diagnose_process_exit(
            r#""C:\tools\git-bash\bin\bash.exe" --version"#,
            STATUS_DLL_INIT_FAILED.0 as u32,
            false,
        )
        .expect("dll init failure is a known diagnostic");
        assert_eq!(diag.kind, "dll_init_failed_msys_namespace");
        assert!(diag.message.contains("BaseNamedObjects"));
        assert!(diag.message.contains("NtCreateDirectoryObject"));
        assert!(diag.message.contains("already enabled"));
        assert!(
            !diag.message.contains("set `ui.disable` to false"),
            "UI is already enabled: {}",
            diag.message
        );
    }

    #[test]
    fn dll_init_failed_git_bash_with_ui_disabled_keeps_win32k_possibility() {
        let diag = diagnose_process_exit(
            r#""C:\tools\git-bash\bin\bash.exe" --version"#,
            STATUS_DLL_INIT_FAILED.0 as u32,
            true,
        )
        .expect("dll init failure is a known diagnostic");
        assert_eq!(diag.kind, "dll_init_failed_msys_namespace");
        assert!(diag.message.contains("If its output reports"));
        assert!(diag.message.contains("NtCreateDirectoryObject"));
        assert!(diag.message.contains("set `ui.disable` to false"));
    }

    #[test]
    fn dll_init_failed_ucrt_python_under_msys64_keeps_ui_diagnostic() {
        let diag = diagnose_process_exit(
            r#""C:\msys64\ucrt64\bin\python.exe""#,
            STATUS_DLL_INIT_FAILED.0 as u32,
            true,
        )
        .expect("dll init failure is a known diagnostic");
        assert_eq!(diag.kind, "dll_init_failed_ui_required");
    }

    #[test]
    fn dll_init_failed_git_bash_ucrt_bash_keeps_ui_diagnostic() {
        let diag = diagnose_process_exit(
            r#""C:\tools\git-bash\ucrt64\bin\bash.exe""#,
            STATUS_DLL_INIT_FAILED.0 as u32,
            true,
        )
        .expect("dll init failure is a known diagnostic");
        assert_eq!(diag.kind, "dll_init_failed_ui_required");
    }

    #[test]
    fn dll_init_failed_git_usr_bin_sh_explains_object_namespace() {
        let diag = diagnose_process_exit(
            r#""C:\Program Files\Git\usr\bin\sh.exe" -c "echo hi""#,
            STATUS_DLL_INIT_FAILED.0 as u32,
            true,
        )
        .expect("dll init failure is a known diagnostic");
        assert_eq!(diag.kind, "dll_init_failed_msys_namespace");
    }

    #[test]
    fn dll_init_failed_argument_mentioning_msys_keeps_ui_diagnostic() {
        let diag = diagnose_process_exit(
            r#""C:\Program Files\PowerShell\7\pwsh.exe" -File C:\src\msys2-runtime\build.ps1"#,
            STATUS_DLL_INIT_FAILED.0 as u32,
            true,
        )
        .expect("dll init failure is a known diagnostic");
        assert_eq!(diag.kind, "dll_init_failed_ui_required");
    }

    #[test]
    fn dll_init_failed_system32_bash_keeps_ui_diagnostic() {
        let diag = diagnose_process_exit(
            r#""C:\Windows\System32\bash.exe" --version"#,
            STATUS_DLL_INIT_FAILED.0 as u32,
            true,
        )
        .expect("dll init failure is a known diagnostic");
        assert_eq!(diag.kind, "dll_init_failed_ui_required");
    }

    #[test]
    fn dll_init_failed_busybox_bash_keeps_ui_diagnostic() {
        let diag = diagnose_process_exit(
            r#""C:\MinGit\ucrt64\bin\bash.exe" -c "echo hi""#,
            STATUS_DLL_INIT_FAILED.0 as u32,
            true,
        )
        .expect("dll init failure is a known diagnostic");
        assert_eq!(diag.kind, "dll_init_failed_ui_required");
    }

    #[test]
    fn git_bash_ordinary_exit_has_no_dll_init_diagnostic() {
        let diag = diagnose_process_exit(r#""C:\tools\git-bash\bin\bash.exe" --version"#, 1, true);
        assert!(diag.is_none());
    }

    #[test]
    fn pwsh_nonzero_exit_has_no_filesystem_diagnostic() {
        let diag = diagnose_process_exit(r#""C:\Program Files\PowerShell\7\pwsh.exe""#, 1, true);
        assert!(diag.is_none());
    }

    #[test]
    fn packaged_app_exit_has_packaged_app_diagnostic() {
        let cmd = r#""C:\Program Files\WindowsApps\Microsoft.PowerShell_7.4.0\pwsh.exe""#;
        let diag = diagnose_process_exit(cmd, 1, true);
        assert!(diag.is_some());
        assert_eq!(diag.unwrap().kind, "packaged_app");
    }

    // -- extract_exe_from_command_line tests --

    #[test]
    fn extract_exe_quoted_path_with_spaces() {
        let cmd = r#""C:\Program Files\WindowsApps\Microsoft.PowerShell_7.6.1.0_x64__8wekyb3d8bbwe\pwsh.exe" -NoProfile -NoLogo"#;
        let exe = extract_exe_from_command_line(cmd);
        assert_eq!(
            exe,
            r"C:\Program Files\WindowsApps\Microsoft.PowerShell_7.6.1.0_x64__8wekyb3d8bbwe\pwsh.exe"
        );
    }

    #[test]
    fn extract_exe_unquoted() {
        assert_eq!(
            extract_exe_from_command_line("pwsh.exe -NoProfile"),
            "pwsh.exe"
        );
    }

    #[test]
    fn extract_exe_quoted_no_args() {
        let cmd = r#""C:\Program Files\PowerShell\7\pwsh.exe""#;
        assert_eq!(
            extract_exe_from_command_line(cmd),
            r"C:\Program Files\PowerShell\7\pwsh.exe"
        );
    }

    #[test]
    fn extract_exe_empty() {
        assert_eq!(extract_exe_from_command_line(""), "");
    }

    #[test]
    fn resolve_extensionless_name_prefers_exe() {
        let dir = tempfile::tempdir().expect("temp dir");
        let bash_exe = dir.path().join("bash.exe");
        std::fs::write(&bash_exe, b"").expect("bash.exe");
        std::fs::write(dir.path().join("bash"), b"").expect("extensionless bash");

        let resolved = resolve_exe_in_directories(
            Path::new("bash"),
            std::iter::once(dir.path().to_path_buf()),
        )
        .expect("bash.exe on the search path");
        assert_eq!(resolved, bash_exe);
    }

    #[test]
    fn resolve_extensionless_sh_keeps_git_usr_bin_diagnostic() {
        let dir = tempfile::tempdir().expect("temp dir");
        let bin = dir.path().join("Git").join("usr").join("bin");
        std::fs::create_dir_all(&bin).expect("Git usr bin");
        let sh_exe = bin.join("sh.exe");
        std::fs::write(&sh_exe, b"").expect("sh.exe");

        let resolved =
            resolve_exe_in_directories(Path::new("sh"), std::iter::once(bin)).expect("sh.exe");
        assert_eq!(resolved, sh_exe);

        let diag = diagnose_process_exit(
            &format!("\"{}\" -c echo", resolved.display()),
            STATUS_DLL_INIT_FAILED.0 as u32,
            true,
        )
        .expect("dll init failure is a known diagnostic");
        assert_eq!(diag.kind, "dll_init_failed_msys_namespace");
    }
}
