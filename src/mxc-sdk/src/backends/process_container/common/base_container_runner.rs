// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `BaseContainerRunner` — executes scripts through the Windows BaseContainer APIs.
//!
//! The runner uses the PSEC / `CreateProcessSecurityEnvironment` two-phase
//! contract and attaches the resulting environment to `CreateProcessW`.

use std::ffi::c_void;
use std::fmt::Write;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::learning_mode_core::{
    capture_diagnostics::CaptureAnalysis, capture_sibling_path, relocate_output_file, AnalyzeError,
    OutputAccess,
};
use crate::learning_mode_windows::{
    EtlDenialAnalyzer, LearningModeApi, LearningModeError, LearningModeTraceSources,
};
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, GetLastError, SetHandleInformation, DUPLICATE_SAME_ACCESS,
    ERROR_CALL_NOT_IMPLEMENTED, E_NOTIMPL, HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows::Win32::System::Threading::{
    CreateProcessW, GetCurrentProcess, GetExitCodeProcess, TerminateProcess, WaitForSingleObject,
    EXTENDED_STARTUPINFO_PRESENT, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOW,
};
use windows_core::{PCWSTR, PWSTR};

use crate::learning_mode_core::capture_output::{
    combine_capture_and_cleanup_results, combine_process_and_teardown_results,
    random_capture_suffix, remove_internal_capture_file, unique_denials_output_path,
    write_stderr_line_best_effort,
};
use crate::mxc_common::api_set::is_api_set_implemented;
use crate::mxc_common::audit::{
    sanitize_identity, AuditEvent, AuditEventName, KillMethod, OperationStatus, TeardownSkipReason,
    TeardownStatus,
};
use crate::mxc_common::config_deserialize::escape_diagnostic_text;
use crate::mxc_common::error::WxcError;
use crate::mxc_common::log_symbols::EMOJI_SECTION;
use crate::mxc_common::logger::Logger;
use crate::mxc_common::models::{
    CaptureDenialsErrorOutput, CaptureDenialsOutput, ContainmentBackend, ExecutionRequest,
    FailurePhase, SandboxOutputMetadata, ScriptResponse,
};
use crate::mxc_common::mxc_error::MxcError;
use crate::mxc_common::process_util::{
    create_std_pipes, InterruptiblePipeReader, OwnedHandle, PipeReadCanceller, PipeWriter,
    SendOwnedHandle,
};
use crate::mxc_common::sandbox_process::{
    boxed_closer, cancel_and_join_discard, duplicate_and_take_native_stdio, spawn_discard,
    take_boxed_read, take_boxed_write, NativeStdio, SandboxBackend, SandboxProcess, StdioMode,
    StreamCloser,
};
use crate::mxc_common::script_runner::get_timeout_milliseconds;
use crate::mxc_common::string_util;
use crate::mxc_common::validator::{validate_network_policy_support, NetworkPolicySupport};
use crate::process_container_common::base_container_helpers::{
    build_psec_v1_security_environment_spec, has_conflicting_proxy_identity,
};
use crate::process_container_common::capture_output::write_capture_denials_document;
use crate::process_container_common::job_object::UiJobObject;
use crate::process_container_common::launch_diagnostics::{
    diagnose_create_process_failure, diagnose_missing_required_env, diagnose_process_exit,
    validate_required_child_env,
};
use crate::process_container_common::native_capture::CaptureSession;
use crate::process_container_common::policy_restriction;
use crate::process_container_common::secenv::{
    self, CreationError, ProcessSecurityEnvironment, SecurityEnvironmentStartupInfo,
    SecurityEnvironmentSupport, SecurityEnvironmentVersion, PROCESS_SECURITY_ENVIRONMENT_FLAG_NONE,
    SECURITY_ENVIRONMENT_API_SET,
};

use windows::Win32::System::Threading::{
    ResumeThread, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
};

trait CaptureDenialAnalyzer {
    fn analyze_capture(&self, source_path: &Path) -> Result<CaptureAnalysis, AnalyzeError>;
}

impl CaptureDenialAnalyzer for EtlDenialAnalyzer {
    fn analyze_capture(&self, source_path: &Path) -> Result<CaptureAnalysis, AnalyzeError> {
        EtlDenialAnalyzer::analyze_capture(self, source_path)
    }
}

/// Build the environment block handed to the contained child.
///
/// Honors the three states of [`ExecutionRequest::env`]:
///
/// * `None` — no environment supplied. The child gets a clean default user
///   profile block (never the `wxc-exec` process's own variables).
/// * `Some(entries)` — the caller's environment, used **verbatim**. MXC adds
///   nothing to it, including when `entries` is empty: an explicitly empty
///   environment produces an empty block, not the default one. Proxy variables
///   are still injected, because the proxy is enforced policy rather than
///   inherited environment.
///
/// When `inherit_default_env` is set, `entries` is layered on top of the
/// default block instead of replacing it, which is the supported way to ask for
/// "the user's profile block plus these".
fn build_child_env_block(request: &ExecutionRequest) -> Result<Option<Vec<u16>>, WxcError> {
    let proxy_address = if request.policy.runtime_network_proxy_specified {
        request.policy.network_proxy.address.as_ref()
    } else {
        None
    };

    let entries = match request.env.as_deref() {
        None => {
            let mut entries =
                crate::process_container_common::environment::create_default_env_entries()?;
            if let Some(address) = proxy_address {
                crate::process_container_common::environment::inject_proxy_vars(
                    &mut entries,
                    address,
                );
            }
            entries
        }
        Some(supplied) if request.inherit_default_env => {
            crate::process_container_common::environment::build_inherited_entries(
                supplied,
                proxy_address,
            )?
        }
        Some(supplied) => crate::process_container_common::environment::build_explicit_entries(
            supplied,
            proxy_address,
        ),
    };
    Ok(Some(
        crate::process_container_common::environment::encode_env_block(&entries),
    ))
}

const CAPTURE_API_AVAILABLE_LOG: &str =
    "captureDenials: learning-mode trace API available (processmodel.dll)";
const PSEC_ENUMERATE_PATHS_UNSUPPORTED_MSG: &str = "processContainer.filesystem.enumeratePaths requires Process Security Environment contract version 1.1 \
     and QueryProcessSecurityEnvironmentSupport to advertise PSE_SUPPORT_FS_ENUMERATE; this OS \
     build does not support that policy, and enumeration-only access cannot fall back to \
     AppContainer enforcement";
const PSEC_BASELINE_UNSUPPORTED_MSG: &str =
    "this host does not support the baseline Process Security Environment contract version, so \
     the BaseContainer backend cannot be provided";
const CREATE_PROCESS_IN_SECURITY_ENVIRONMENT_API: &str =
    "CreateProcessW(PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT)";
const RETAINED_CAPTURE_MAX_AGE: std::time::Duration =
    std::time::Duration::from_secs(7 * 24 * 60 * 60);

fn log_base_network_policy_audit(
    request: &ExecutionRequest,
    identity: &str,
    status: OperationStatus,
    logger: &mut Logger,
) {
    if logger.has_diagnostic_sink() {
        let record =
            crate::process_container_common::network_policy_helpers::network_policy_applied_record(
                &request.policy,
                sanitize_identity(identity),
                "base-container",
                request.policy.network_proxy.address.as_ref(),
                status,
            );
        logger.log_audit_event(&record);
    }
}

#[derive(Debug)]
struct CaptureCleanupError {
    output: CaptureDenialsOutput,
    cleanup_message: String,
}

impl std::fmt::Display for CaptureCleanupError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.cleanup_message)
    }
}

impl std::error::Error for CaptureCleanupError {}

/// True when a Win32 error code signals the BaseContainer feature is not
/// enabled on this build (symbol present, capability gated off).
fn is_api_not_implemented(err: u32) -> bool {
    err == ERROR_CALL_NOT_IMPLEMENTED.0 || err == E_NOTIMPL.0 as u32
}

pub(crate) trait CaptureSessionOps {
    fn environment(&self) -> HANDLE;
    fn finish(
        self: Box<Self>,
        output_path: Option<&std::path::Path>,
    ) -> Result<(), crate::learning_mode_windows::LearningModeError>;
}

impl CaptureSessionOps for CaptureSession {
    fn environment(&self) -> HANDLE {
        self.environment()
    }

    fn finish(
        self: Box<Self>,
        output_path: Option<&std::path::Path>,
    ) -> Result<(), crate::learning_mode_windows::LearningModeError> {
        (*self).finish(output_path)
    }
}

pub(crate) trait CaptureSessionFactory: Send + Sync {
    fn trace_sources(
        &self,
    ) -> Result<LearningModeTraceSources, crate::learning_mode_windows::LearningModeError>;

    fn begin(
        &self,
        sandbox_specification: &[u8],
        flags: u32,
    ) -> Result<Box<dyn CaptureSessionOps>, CreationError>;
}

struct RealCaptureSessionFactory;

impl CaptureSessionFactory for RealCaptureSessionFactory {
    fn trace_sources(
        &self,
    ) -> Result<LearningModeTraceSources, crate::learning_mode_windows::LearningModeError> {
        #[cfg(test)]
        if let Some(sources) = secenv::injected_capture_trace_sources() {
            return Ok(sources);
        }
        LearningModeApi::load().map(|api| api.trace_sources())
    }

    fn begin(
        &self,
        sandbox_specification: &[u8],
        flags: u32,
    ) -> Result<Box<dyn CaptureSessionOps>, CreationError> {
        let environment = secenv::create_with_diagnostics(sandbox_specification, flags)?;
        CaptureSession::begin_with_environment(environment)
            .map(|session| Box::new(session) as Box<dyn CaptureSessionOps>)
            .map_err(Into::into)
    }
}

/// Request-level BaseContainer eligibility. This is the authoritative decision
/// consumed by dispatch and request probing; callers must not reconstruct
/// eligibility from individual host capability probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BaseContainerRequestDecision {
    Serviceable,
    InvalidFilesystemPath { field: &'static str, path: String },
    Unavailable,
    PolicyIncompatible,
    DeniedPathsUnsupported,
    EnumeratePathsUnsupported,
    NativeCaptureUnavailable,
}

impl BaseContainerRequestDecision {
    pub(crate) fn can_service_request(&self) -> bool {
        matches!(self, Self::Serviceable)
    }

    pub(crate) fn rejection_message(&self) -> Option<String> {
        let message = match self {
            Self::Serviceable => return None,
            Self::InvalidFilesystemPath { field, path } => {
                return Some(format!(
                    "{field} contains an invalid path \"{}\": \
                     expected a fully qualified Windows filesystem path; \
                     ProcessContainer does not resolve policy paths against process.cwd",
                    escape_diagnostic_text(path)
                ));
            }
            Self::Unavailable => "Windows ProcessContainer is unavailable: PSEC is not enabled",
            Self::PolicyIncompatible =>
                "Windows ProcessContainer cannot enforce the requested LPAC or legacy network.proxy policy",
            Self::DeniedPathsUnsupported =>
                "Windows ProcessContainer requires native PSEC denied-path support for this request",
            Self::EnumeratePathsUnsupported =>
                "Windows ProcessContainer requires native PSEC enumeration-only access support for this request",
            Self::NativeCaptureUnavailable =>
                "Windows ProcessContainer requires native Learning Mode capture support for this request",
        };
        Some(message.to_owned())
    }

    /// The typed error for a request native PSEC cannot service.
    // SDK v2: PolicyIncompatible, DeniedPathsUnsupported and
    // EnumeratePathsUnsupported report policy_validation.
    // See docs/development/plans/sdk-v2-error-codes.md.
    pub(crate) fn rejection_error(self) -> Option<MxcError> {
        self.rejection_message().map(|message| match self {
            Self::InvalidFilesystemPath { .. } => MxcError::policy_validation(message),
            _ => MxcError::backend_unavailable(message),
        })
    }
}

/// Script runner that launches through a process security environment.
pub struct BaseContainerRunner {
    capture_factory: Arc<dyn CaptureSessionFactory>,
    request_serviceability_confirmed: bool,
    #[cfg(test)]
    process_launcher: fn(BaseProcessLaunch<'_>) -> windows_core::Result<()>,
}

impl Default for BaseContainerRunner {
    fn default() -> Self {
        Self {
            capture_factory: Arc::new(RealCaptureSessionFactory),
            request_serviceability_confirmed: false,
            #[cfg(test)]
            process_launcher: create_base_process,
        }
    }
}

impl BaseContainerRunner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a runner for `request`, or return why native PSEC cannot fully
    /// enforce it. The serviceability decision is made once here, so
    /// validation during execution does not repeat the OS capability check.
    pub(crate) fn for_request(request: &ExecutionRequest) -> Result<Self, MxcError> {
        match Self::can_backend_service_request(request).rejection_error() {
            Some(error) => Err(error),
            None => Ok(Self {
                request_serviceability_confirmed: true,
                ..Self::default()
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_capture_factory(capture_factory: Arc<dyn CaptureSessionFactory>) -> Self {
        Self {
            capture_factory,
            request_serviceability_confirmed: true,
            process_launcher: create_base_process,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_process_launcher(
        mut self,
        launcher: fn(BaseProcessLaunch<'_>) -> windows_core::Result<()>,
    ) -> Self {
        self.process_launcher = launcher;
        self
    }

    fn build_capture_aware_security_environment_spec(
        &self,
        request: &ExecutionRequest,
        version: SecurityEnvironmentVersion,
    ) -> Result<(Vec<u8>, bool), ScriptResponse> {
        let capture_network_decisions = match request.policy.capture_denials.as_ref() {
            Some(_) => self
                .capture_factory
                .trace_sources()
                .map_err(|error| {
                    ScriptResponse::error(&format!(
                        "captureDenials: failed to inspect learning-mode trace sources: {error}"
                    ))
                })?
                .includes_network(),
            None => false,
        };
        Ok((
            build_psec_v1_security_environment_spec(request, version, capture_network_decisions),
            capture_network_decisions,
        ))
    }

    /// Whether the process security-environment API set is present.
    pub fn is_base_container_api_present() -> bool {
        #[cfg(test)]
        if let Ok(forced) = std::env::var("MXC_FORCE_BC_USABLE") {
            return forced == "1";
        }

        static PRESENT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *PRESENT.get_or_init(|| is_api_set_implemented(SECURITY_ENVIRONMENT_API_SET))
    }

    /// Whether PSEC and Learning Mode support the selected native capture sources.
    pub fn is_native_capture_available() -> bool {
        #[cfg(test)]
        if let Ok(forced) = std::env::var("MXC_FORCE_NATIVE_CAPTURE_USABLE") {
            return forced == "1";
        }

        Self::native_capture_available_with(Self::is_base_container_api_present(), || {
            LearningModeApi::load().is_ok_and(|api| api.supports_trace_sources())
        })
    }

    fn native_capture_available_with(
        base_container_available: bool,
        learning_mode_abi_available: impl FnOnce() -> bool,
    ) -> bool {
        base_container_available && learning_mode_abi_available()
    }

    /// Whether PSEC can enforce `filesystem.deniedPaths`.
    pub fn supports_native_denied_paths() -> bool {
        #[cfg(test)]
        if let Ok(forced) = std::env::var("MXC_FORCE_DENY_PATHS") {
            return forced == "1";
        }

        Self::is_base_container_api_present()
            && secenv::query_support(SecurityEnvironmentSupport::FileSystemDeny)
    }

    /// Whether PSEC can enforce `processContainer.filesystem.enumeratePaths`.
    pub fn supports_enumerate_paths() -> bool {
        #[cfg(test)]
        if let Ok(forced) = std::env::var("MXC_FORCE_ENUMERATE_PATHS") {
            return forced == "1";
        }

        Self::is_base_container_api_present()
            && secenv::query_support(SecurityEnvironmentSupport::FileSystemEnumerate)
    }

    /// Whether BaseContainer supports native bidirectional host-loopback ingress.
    pub fn supports_ingress_host_loopback_allow() -> bool {
        Self::is_base_container_api_present()
            && secenv::query_support(SecurityEnvironmentSupport::NetworkIngress)
    }

    /// Whether this host supports an identity-less proxy on loopback.
    /// This is not general host-loopback ingress support.
    pub(crate) fn supports_identityless_loopback_proxy() -> Result<bool, LearningModeError> {
        if !Self::is_base_container_api_present() {
            return Ok(false);
        }
        secenv::supports_version(SecurityEnvironmentVersion::V1_0)
    }

    /// The single PSEC version-selection point: start at 1.0 and raise it to
    /// the highest version required by any requested native feature.
    fn choose_min_required_psec_version_for_request(
        request: &ExecutionRequest,
    ) -> SecurityEnvironmentVersion {
        let mut version = SecurityEnvironmentVersion::V1_0;
        if !request.policy.denied_paths.is_empty() {
            version = version.max(SecurityEnvironmentSupport::FileSystemDeny.required_version());
        }
        if !request.policy.enumerate_paths.is_empty() {
            version =
                version.max(SecurityEnvironmentSupport::FileSystemEnumerate.required_version());
        }

        version
    }

    /// Attribute an unsupported PSEC version: a version raised by a requested
    /// policy feature is the request's fault, while an unsupported baseline
    /// means the host does not implement the contract at all.
    fn unsupported_psec_version_response(
        request: &ExecutionRequest,
        psec_version: SecurityEnvironmentVersion,
    ) -> ScriptResponse {
        if psec_version == SecurityEnvironmentVersion::V1_0 {
            // SDK v2: unavailable (backend_unavailable). See docs/development/plans/sdk-v2-error-codes.md.
            return ScriptResponse::rejected(PSEC_BASELINE_UNSUPPORTED_MSG);
        }
        ScriptResponse::rejected(if !request.policy.enumerate_paths.is_empty() {
            PSEC_ENUMERATE_PATHS_UNSUPPORTED_MSG
        } else {
            "the required Process Security Environment schema version is not supported"
        })
    }

    /// The single BaseContainer serviceability decision point: return the first
    /// reason the request cannot be enforced, or
    /// [`BaseContainerRequestDecision::Serviceable`] when every check passes.
    pub(crate) fn can_backend_service_request(
        request: &ExecutionRequest,
    ) -> BaseContainerRequestDecision {
        if let Some(rejection) = Self::filesystem_path_rejection(request) {
            return rejection;
        }
        if !Self::is_base_container_api_present() {
            return BaseContainerRequestDecision::Unavailable;
        }
        if request.policy.least_privilege_mode
            || (request.policy.network_proxy.is_enabled()
                && !request.policy.runtime_network_proxy_specified)
        {
            return BaseContainerRequestDecision::PolicyIncompatible;
        }
        let capture_denials = request.policy.capture_denials.is_some();
        #[cfg(test)]
        let native_capture_available = if capture_denials {
            std::env::var("MXC_FORCE_NATIVE_CAPTURE_USABLE").map_or_else(
                |_| Self::is_native_capture_available(),
                |forced| forced == "1",
            )
        } else {
            true
        };
        #[cfg(not(test))]
        let native_capture_available = !capture_denials || Self::is_native_capture_available();
        if !native_capture_available {
            return BaseContainerRequestDecision::NativeCaptureUnavailable;
        }
        if !request.policy.enumerate_paths.is_empty() && !Self::supports_enumerate_paths() {
            return BaseContainerRequestDecision::EnumeratePathsUnsupported;
        }
        if !request.policy.denied_paths.is_empty() && !Self::supports_native_denied_paths() {
            return BaseContainerRequestDecision::DeniedPathsUnsupported;
        }

        BaseContainerRequestDecision::Serviceable
    }

    fn filesystem_path_rejection(
        request: &ExecutionRequest,
    ) -> Option<BaseContainerRequestDecision> {
        for (field, paths) in [
            ("filesystem.readwritePaths", &request.policy.readwrite_paths),
            ("filesystem.readonlyPaths", &request.policy.readonly_paths),
            ("filesystem.deniedPaths", &request.policy.denied_paths),
            (
                "processContainer.filesystem.enumeratePaths",
                &request.policy.enumerate_paths,
            ),
        ] {
            // PSEC policy paths have no working-directory base. In particular,
            // a relative deny must not silently leave a broader grant in effect.
            if let Some(path) = paths.iter().find(|path| !Path::new(path).is_absolute()) {
                return Some(BaseContainerRequestDecision::InvalidFilesystemPath {
                    field,
                    path: path.clone(),
                });
            }
        }
        None
    }
}

impl BaseContainerRunner {
    /// Validate `request` exactly as strict creation would before building its
    /// specification. Returns the PSEC version and the network-capture state.
    fn validate_for_preparation(
        request: &ExecutionRequest,
    ) -> Result<(SecurityEnvironmentVersion, bool), MxcError> {
        let runner = Self::for_request(request)?;
        crate::mxc_common::validator::validate_common(request)
            .map_err(ScriptResponse::into_mxc_error)?;
        runner
            .validate(request)
            .map_err(ScriptResponse::into_mxc_error)?;
        let version = Self::supported_security_environment_version(request)
            .map_err(ScriptResponse::into_mxc_error)?;
        let (_, capture_network_decisions) = runner
            .build_capture_aware_security_environment_spec(request, version)
            .map_err(ScriptResponse::into_mxc_error)?;
        Ok((version, capture_network_decisions))
    }

    pub(crate) fn prepare_policy_request(
        request: &ExecutionRequest,
        failures: &crate::mxc_common::policy_failures::PolicyFailures,
    ) -> Result<ExecutionRequest, MxcError> {
        let (_, capture_network_decisions) = Self::validate_for_preparation(request)?;
        let candidate =
            policy_restriction::prepare_request(request, failures, capture_network_decisions)
                .map_err(ScriptResponse::into_mxc_error)?;
        Self::validate_for_preparation(&candidate)?;
        Ok(candidate)
    }

    pub(crate) fn verify_prepared_policy(
        expected: &ExecutionRequest,
        actual: &ExecutionRequest,
    ) -> Result<(), MxcError> {
        fn specification(request: &ExecutionRequest) -> Result<Vec<u8>, MxcError> {
            let (version, capture) = BaseContainerRunner::validate_for_preparation(request)?;
            let mut canonical = request.clone();
            canonical.policy.capabilities =
                crate::process_container_common::base_container_helpers::effective_capabilities(
                    request, capture,
                )
                .into_iter()
                .map(|entry| entry.to_ascii_lowercase())
                .collect();
            canonical.policy.capabilities.sort();
            canonical.policy.capabilities.dedup();
            Ok(build_psec_v1_security_environment_spec(
                &canonical, version, capture,
            ))
        }
        if specification(expected)? != specification(actual)?
            || expected.source_contract != actual.source_contract
            || expected.policy.capture_denials != actual.policy.capture_denials
            || expected.policy.runtime_network_proxy_specified
                != actual.policy.runtime_network_proxy_specified
            || expected
                .policy
                .network_proxy
                .address
                .as_ref()
                .map(|address| address.to_url())
                != actual
                    .policy
                    .network_proxy
                    .address
                    .as_ref()
                    .map(|address| address.to_url())
        {
            return Err(MxcError::policy_validation(
                "the prepared JSON does not reproduce the safely restricted policy",
            ));
        }
        Ok(())
    }

    fn supported_security_environment_version(
        request: &ExecutionRequest,
    ) -> Result<SecurityEnvironmentVersion, ScriptResponse> {
        let version = Self::choose_min_required_psec_version_for_request(request);
        let supported = secenv::supports_version(version).map_err(|error| {
            ScriptResponse::unavailable(&format!(
                "failed to query Process Security Environment contract support: {error}"
            ))
        })?;
        if !supported {
            return Err(Self::unsupported_psec_version_response(request, version));
        }
        Ok(version)
    }

    /// Set up and launch the BaseContainer child, returning a [`BaseChild`] the
    /// caller runs to completion (blocking) or wraps in a streaming handle. When
    /// stdio is piped the caller drives the streams; otherwise the child
    /// inherits the parent's standard handles / console.
    fn spawn_base(
        &mut self,
        request: &ExecutionRequest,
        logger: &mut Logger,
        stdio: StdioMode,
    ) -> Result<BaseChild, ScriptResponse> {
        let capture = matches!(stdio, StdioMode::Pipes | StdioMode::MergedPipes);
        let _ = writeln!(
            logger,
            "{EMOJI_SECTION} SECTION: Backend runner 'BaseContainer'"
        );

        // --- Native learning-mode capabilities ---
        // Emit per-capability diagnostics (informational for `learningModeLogging`,
        // a security warning for `permissiveLearningMode`).
        crate::process_container_common::environment::log_learning_mode_capability_diagnostics(
            &request.policy.capabilities,
            logger,
        );

        let psec_version = Self::supported_security_environment_version(request)?;

        if let Some(addr) = request.policy.network_proxy.address.as_ref() {
            let _ = writeln!(logger, "effective proxy: {}", addr.to_url());
            let _ = writeln!(
                logger,
                "warning: proxy support on Windows is best-effort -- only scripts that use \
                 the WinHTTP stack will be proxied; other HTTP stacks may bypass it.",
            );
        }
        let _ = writeln!(logger, "{EMOJI_SECTION} SECTION: Build sandbox spec");
        let capture_denials = request.policy.capture_denials.clone();
        if capture_denials.is_some() {
            let _ = writeln!(logger, "{EMOJI_SECTION} SECTION: captureDenials");
        }

        let (process_security_environment_spec, _) =
            self.build_capture_aware_security_environment_spec(request, psec_version)?;
        let _ = writeln!(
            logger,
            "process security environment spec built (PSEC {}.{}, {} bytes)",
            psec_version.major,
            psec_version.minor,
            process_security_environment_spec.len()
        );

        // Resolve the capture paths:
        //   * `capture_etl_path` — a runner-managed `.etl` in a protected
        //     per-run directory for native capture.
        //   * `capture_output_path` — the JSON denials deliverable that consuming
        //     apps read: caller-specified via `captureDenials.outputPath` when
        //     provided, else a managed per-run temp `.json` file.
        //   * `retained_etl_destination` — where a retained ETL moves after
        //     analysis when the caller set `outputPath`.
        let mut managed_capture = capture_denials
            .as_ref()
            .map(|config| managed_capture_output_path(config.retain_etl))
            .transpose()?;
        let capture_output_path = capture_denials
            .as_ref()
            .map(|config| unique_denials_output_path(config.output_path.as_deref()))
            .transpose()
            .map_err(|error| ScriptResponse::error(&error))?;
        let retained_etl_destination = capture_denials
            .as_ref()
            .filter(|config| config.retain_etl && config.output_path.is_some())
            .and(capture_output_path.as_deref())
            .map(|report| capture_sibling_path(report, "trace.etl"))
            .transpose()
            .map_err(|error| ScriptResponse::error(&format!("captureDenials {error}")))?;

        let _ = writeln!(logger, "{EMOJI_SECTION} SECTION: Load API");

        let _ = writeln!(logger, "{EMOJI_SECTION} SECTION: Launch process");

        // 3. Build the command line, passed directly to the process-creation API.
        let mut cmd_wide = string_util::to_wide(&request.script_code);

        // Always pass a concrete directory rather than inheriting the parent's cwd.
        let working_directory =
            crate::process_container_common::working_directory::launch_working_directory(request);
        let _ = writeln!(
            logger,
            "working directory: {}",
            working_directory.describe()
        );
        let cwd_wide = string_util::to_wide(&working_directory.path);

        let identity = "<process-security-environment>".to_string();

        // --- Determine STDIO mode ---
        // If wxc-exec's stdout or stderr is not a terminal (i.e., piped by the SDK),
        // we forward our own std handles to the child via STARTF_USESTDHANDLES so the
        // child's output streams directly to the SDK in real time.
        //
        // In capture mode (`StdioMode::Pipes`) we always take the pipe
        // path and wire the child to capture pipes that the streaming handle
        // reads from.
        let pipe_mode =
            capture || !std::io::stdout().is_terminal() || !std::io::stderr().is_terminal();

        if pipe_mode {
            if capture {
                let _ = writeln!(
                    logger,
                    "STDIO mode: capture (piping child output to the streaming handle)"
                );
            } else {
                let _ = writeln!(
                    logger,
                    "STDIO mode: passthrough (forwarding parent handles to child)"
                );
            }
        }

        // --- Retrieve / create std handles (pipe mode only) ---
        let mut h_stdin = HANDLE::default();
        let mut h_stdout = HANDLE::default();
        let mut h_stderr = HANDLE::default();

        // Capture pipe read-ends (parent side) kept alive until after the wait;
        // child-side ends kept alive until after process creation.
        let mut capture_reads: Option<(OwnedHandle, Option<OwnedHandle>)> = None;
        let mut capture_child_ends: Vec<OwnedHandle> = Vec::new();
        // Parent's stdin write-end; in capture mode it is handed to the caller
        // so they can write to the child.
        let mut captured_stdin_write: Option<OwnedHandle> = None;

        if pipe_mode {
            if capture {
                let (stdin_read, stdin_write) = match create_std_pipes(false) {
                    Ok(p) => p,
                    Err(e) => return Err(ScriptResponse::error(&format!("stdin pipe: {e}"))),
                };
                let (stdout_read, stdout_write) = match create_std_pipes(true) {
                    Ok(p) => p,
                    Err(e) => return Err(ScriptResponse::error(&format!("stdout pipe: {e}"))),
                };
                h_stdin = stdin_read.get();
                h_stdout = stdout_write.get();
                // Share the pipe, not the handle: the child may close either
                // output handle while continuing to write through the other.
                let stderr_read = if stdio == StdioMode::MergedPipes {
                    let mut duplicate = HANDLE::default();
                    // SAFETY: stdout_write keeps the source live, and duplicate
                    // receives a new inheritable handle owned below.
                    if let Err(e) = unsafe {
                        DuplicateHandle(
                            GetCurrentProcess(),
                            h_stdout,
                            GetCurrentProcess(),
                            &mut duplicate,
                            0,
                            true,
                            DUPLICATE_SAME_ACCESS,
                        )
                    } {
                        return Err(ScriptResponse::error(&format!(
                            "stderr pipe duplication: {e}"
                        )));
                    }
                    let stderr_write = OwnedHandle::new(duplicate);
                    h_stderr = stderr_write.get();
                    capture_child_ends.push(stderr_write);
                    None
                } else {
                    let (stderr_read, stderr_write) = match create_std_pipes(true) {
                        Ok(p) => p,
                        Err(e) => return Err(ScriptResponse::error(&format!("stderr pipe: {e}"))),
                    };
                    h_stderr = stderr_write.get();
                    capture_child_ends.push(stderr_write);
                    Some(stderr_read)
                };

                capture_child_ends.push(stdin_read);
                capture_child_ends.push(stdout_write);
                captured_stdin_write = Some(stdin_write);
                capture_reads = Some((stdout_read, stderr_read));
            } else {
                h_stdin = match unsafe { GetStdHandle(STD_INPUT_HANDLE) } {
                    Ok(h) => h,
                    Err(e) => {
                        return Err(ScriptResponse::error(&format!("GetStdHandle(STDIN): {e}")));
                    }
                };
                h_stdout = match unsafe { GetStdHandle(STD_OUTPUT_HANDLE) } {
                    Ok(h) => h,
                    Err(e) => {
                        return Err(ScriptResponse::error(&format!("GetStdHandle(STDOUT): {e}")));
                    }
                };
                h_stderr = match unsafe { GetStdHandle(STD_ERROR_HANDLE) } {
                    Ok(h) => h,
                    Err(e) => {
                        return Err(ScriptResponse::error(&format!("GetStdHandle(STDERR): {e}")));
                    }
                };

                if h_stdin.is_invalid() || h_stdin == HANDLE::default() {
                    return Err(ScriptResponse::error(
                        "GetStdHandle(STDIN) returned null/invalid handle",
                    ));
                }
                if h_stdout.is_invalid() || h_stdout == HANDLE::default() {
                    return Err(ScriptResponse::error(
                        "GetStdHandle(STDOUT) returned null/invalid handle",
                    ));
                }
                if h_stderr.is_invalid() || h_stderr == HANDLE::default() {
                    return Err(ScriptResponse::error(
                        "GetStdHandle(STDERR) returned null/invalid handle",
                    ));
                }

                // Ensure the handles are inheritable.
                unsafe {
                    if let Err(e) =
                        SetHandleInformation(h_stdin, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)
                    {
                        return Err(ScriptResponse::error(&format!(
                            "SetHandleInformation(STDIN): {e}"
                        )));
                    }
                    if let Err(e) =
                        SetHandleInformation(h_stdout, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)
                    {
                        return Err(ScriptResponse::error(&format!(
                            "SetHandleInformation(STDOUT): {e}"
                        )));
                    }
                    if let Err(e) =
                        SetHandleInformation(h_stderr, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)
                    {
                        return Err(ScriptResponse::error(&format!(
                            "SetHandleInformation(STDERR): {e}"
                        )));
                    }
                }
            }
        }

        // STARTUPINFOW -- in pipe mode, pass parent handles via STARTF_USESTDHANDLES
        // so child output streams directly to the SDK caller.
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            dwFlags: if pipe_mode {
                STARTF_USESTDHANDLES
            } else {
                Default::default()
            },
            hStdInput: h_stdin,
            hStdOutput: h_stdout,
            hStdError: h_stderr,
            ..unsafe { std::mem::zeroed() }
        };
        #[allow(unused_assignments)]
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        // Environment block for the sandboxed child.
        // Explicit variables are always isolated from the parent environment.
        // CreateProcessW must receive an explicit clean block or it would
        // inherit all wxc-exec process variables.
        let env_block = build_child_env_block(request).map_err(|error| {
            ScriptResponse::error(&format!(
                "failed to create a clean child environment: {error}"
            ))
        })?;

        // Suppress the empty console window for console-subsystem children when
        // stdio is piped (no console is shared). In console-sharing mode (ConPTY)
        // the child inherits the parent's live console for interactive I/O, so
        // CREATE_NO_WINDOW must not be set there.
        let no_window_flag = if pipe_mode { CREATE_NO_WINDOW.0 } else { 0 };
        // Create the child suspended so its main thread cannot spawn any
        // descendant before we've assigned it to the job object below.
        let creation_flags = CREATE_SUSPENDED.0
            | no_window_flag
            | if env_block.is_some() {
                CREATE_UNICODE_ENVIRONMENT.0
            } else {
                0
            };

        let _ = writeln!(logger, "launching: {}", request.script_code);
        let _ = writeln!(logger, "identity: {identity}");

        let current_creation_flags = creation_flags;

        let mut capture_session: Option<Box<dyn CaptureSessionOps>> = None;
        let mut security_environment: Option<ProcessSecurityEnvironment> = None;
        {
            let psec_spec = process_security_environment_spec.as_slice();
            if capture_denials.is_some() {
                match self
                    .capture_factory
                    .begin(psec_spec, PROCESS_SECURITY_ENVIRONMENT_FLAG_NONE)
                {
                    Ok(session) => {
                        let _ = writeln!(
                            logger,
                            "{CAPTURE_API_AVAILABLE_LOG}; security environment and trace started"
                        );
                        capture_session = Some(session);
                    }
                    Err(e) => {
                        let msg = e.message(true);
                        let _ = writeln!(logger, "Error: {msg}");
                        log_base_network_policy_audit(
                            request,
                            &identity,
                            OperationStatus::Failure,
                            logger,
                        );
                        return Err(e.response(true));
                    }
                }
            } else {
                let result = secenv::create_with_diagnostics(
                    psec_spec,
                    PROCESS_SECURITY_ENVIRONMENT_FLAG_NONE,
                );
                match result {
                    Ok(environment) => {
                        let _ = writeln!(
                            logger,
                            "process security environment created (processmodel.dll)"
                        );
                        security_environment = Some(environment);
                    }
                    Err(error) => {
                        let msg = error.message(false);
                        let _ = writeln!(logger, "Error: {msg}");
                        log_base_network_policy_audit(
                            request,
                            &identity,
                            OperationStatus::Failure,
                            logger,
                        );
                        return Err(error.response(false));
                    }
                }
            }
        }

        pi = unsafe { std::mem::zeroed() };
        let inherited_handles = if pipe_mode {
            vec![h_stdin, h_stdout, h_stderr]
        } else {
            Vec::new()
        };
        let environment_handle = capture_session
            .as_ref()
            .map(|session| session.environment())
            .or_else(|| {
                security_environment
                    .as_ref()
                    .map(ProcessSecurityEnvironment::raw)
            })
            .expect("PSEC environment owner is initialized before launch");
        let extended_startup =
            match SecurityEnvironmentStartupInfo::new(si, environment_handle, &inherited_handles) {
                Ok(startup) => startup,
                Err(primary) => {
                    let cleanup_error = capture_session
                        .take()
                        .map(|session| session.finish(None))
                        .unwrap_or(Ok(()))
                        .err();
                    let mut msg =
                        format!("failed to attach the process security environment: {primary}");
                    if let Some(cleanup_error) = &cleanup_error {
                        let _ = write!(
                        msg,
                        "; additionally failed to discard the learning-mode trace: {cleanup_error}"
                    );
                    }
                    let _ = writeln!(logger, "Error: {msg}");
                    log_base_network_policy_audit(
                        request,
                        &identity,
                        OperationStatus::Failure,
                        logger,
                    );
                    let failure_phase = if primary.is_api_unavailable()
                        || cleanup_error.as_ref().is_some_and(
                            crate::learning_mode_windows::LearningModeError::is_api_unavailable,
                        ) {
                        FailurePhase::BackendUnavailable
                    } else {
                        FailurePhase::LaunchFailed
                    };
                    return Err(ScriptResponse::failed(failure_phase, &msg));
                }
            };
        let launch = BaseProcessLaunch {
            command_line: &mut cmd_wide,
            working_directory: &cwd_wide,
            environment: env_block.as_deref(),
            inherit_handles: !inherited_handles.is_empty(),
            creation_flags: PROCESS_CREATION_FLAGS(
                current_creation_flags | EXTENDED_STARTUPINFO_PRESENT.0,
            ),
            startup: &extended_startup,
            process_information: &mut pi,
        };
        #[cfg(not(test))]
        let result = create_base_process(launch);
        #[cfg(test)]
        let result = (self.process_launcher)(launch);
        let (success, last_error) = if result.is_ok() {
            (1, None)
        } else {
            (0, Some(unsafe { GetLastError() }))
        };

        if success == 0 {
            let err = last_error.unwrap_or_else(|| unsafe { GetLastError() });
            // Clean up any partially-populated handles from the failed API call.
            unsafe {
                if !pi.hProcess.is_invalid() {
                    let _ = CloseHandle(pi.hProcess);
                }
                if !pi.hThread.is_invalid() {
                    let _ = CloseHandle(pi.hThread);
                }
            }
            let capture_cleanup_error = capture_session
                .take()
                .and_then(|session| session.finish(None).err());

            //
            // Diagnose the launch failure (FailurePhase::LaunchFailed).
            //
            let diagnostic_env = if request.inherit_default_env {
                None
            } else {
                request.env.as_deref()
            };
            let diag = diagnose_missing_required_env(err.0, diagnostic_env)
                .unwrap_or_else(|| diagnose_create_process_failure(err.0, &request.script_code));

            let mut extended_error = format!(
                "{CREATE_PROCESS_IN_SECURITY_ENVIRONMENT_API} failed: {err:?} (working directory: {})",
                working_directory.describe()
            );
            if let Some(cleanup_error) = capture_cleanup_error {
                let _ = write!(
                    extended_error,
                    "; capture teardown also failed: {cleanup_error}"
                );
            }
            let _ = writeln!(logger, "Error: {extended_error}");

            let _ = writeln!(
                logger,
                "Error: Launch diagnostic [{}]: {}",
                diag.kind, diag.message
            );

            // Classify a disabled-feature error as BackendUnavailable; any
            // other launch error stays LaunchFailed.
            let failure_phase = if is_api_not_implemented(err.0) {
                FailurePhase::BackendUnavailable
            } else {
                FailurePhase::LaunchFailed
            };

            return Err(ScriptResponse {
                extended_error,
                ..ScriptResponse::failed(failure_phase, &diag.message)
            });
        }

        let _ = writeln!(logger, "process created (PID: {})", pi.dwProcessId);

        // Child has inherited the pipe handles; close the parent's child-side
        // ends so the read-ends observe EOF when the child exits.
        capture_child_ends.clear();

        let (stdout_read, stderr_read) = match capture_reads {
            Some((out, err)) => (Some(out), err),
            None => (None, None),
        };

        // Assign the child to a job object so the streaming handle's `kill()`
        // (and the timeout / `Drop` paths) can tree-kill it — the child plus
        // every descendant it spawns after assignment. This backend *is* a
        // security boundary, so fail **closed**: if the job cannot be created
        // or the process cannot be assigned, terminate the just-launched child
        // and reject the spawn rather than run a sandbox that cannot be
        // reliably torn down. (Previously this was best-effort: a failed
        // assignment left `job = None`, after which `kill()`/timeout/`Drop`
        // could only `TerminateProcess` the root and no descendant was
        // tree-killed at all.)
        //
        // The child was created suspended (CREATE_SUSPENDED) and is resumed only
        // after this assignment, so no descendant it spawns can escape the job.
        let job = match UiJobObject::new().and_then(|job| {
            // Pass the raw handle — `assign_process` borrows it and does not
            // take ownership. Wrapping it in a temporary `OwnedHandle` here
            // would close `pi.hProcess` when the temporary dropped, leaving the
            // owned handle on the `BaseChild` below pointing at a closed (and
            // possibly reused) handle. Sole ownership stays with that field.
            job.assign_process(pi.hProcess)?;
            Ok(job)
        }) {
            Ok(job) => job,
            Err(e) => {
                let _ = writeln!(
                    logger,
                    "Error: BaseContainer job-object setup failed ({e}); terminating \
                     the child and failing closed — a sandbox that cannot be \
                     tree-killed must not run."
                );
                // The child is already running and there is no job to tree-kill
                // through, so terminate the root directly and reap it before
                // tearing down sandbox / proxy state, upholding the same
                // "enforcement never outlives a live child" invariant as the
                // normal teardown paths.
                unsafe {
                    let _ = TerminateProcess(pi.hProcess, u32::MAX);
                    let _ = WaitForSingleObject(pi.hProcess, u32::MAX);
                    let _ = CloseHandle(pi.hProcess);
                    let _ = CloseHandle(pi.hThread);
                }
                let capture_cleanup_error = capture_session
                    .take()
                    .and_then(|session| session.finish(None).err());

                const JOB_SETUP_FAILED_MSG: &str =
                    "BaseContainer sandbox could not be placed in a job object, so it \
                     could not be reliably terminated; the launch was rejected to \
                     avoid running an uncontainable sandbox.";
                let mut extended_error = format!("BaseContainer job-object setup failed: {e}");
                if let Some(cleanup_error) = capture_cleanup_error {
                    let _ = write!(
                        extended_error,
                        "; capture teardown also failed: {cleanup_error}"
                    );
                }
                return Err(ScriptResponse {
                    extended_error,
                    ..ScriptResponse::failed(FailurePhase::LaunchFailed, JOB_SETUP_FAILED_MSG)
                });
            }
        };

        // The child was created suspended; now that it is in the job object (so
        // every descendant it spawns is captured), resume its main thread.
        // SAFETY: `pi.hThread` is the just-created, still-owned main-thread
        // handle; `ResumeThread` only adjusts its suspend count.
        let previous_suspend_count = unsafe { ResumeThread(pi.hThread) };
        if previous_suspend_count == u32::MAX {
            let mut message = format!(
                "ResumeThread failed for the BaseContainer child: {:?}",
                unsafe { GetLastError() }
            );
            if let Err(error) = job.terminate_and_wait(u32::MAX) {
                let _ = write!(
                    message,
                    "; additionally failed to terminate the sandbox process tree: {error}"
                );
            }
            unsafe {
                let _ = CloseHandle(pi.hProcess);
                let _ = CloseHandle(pi.hThread);
            }
            if let Some(error) = capture_session
                .take()
                .and_then(|session| session.finish(None).err())
            {
                let _ = write!(
                    message,
                    "; additionally failed to discard the learning-mode trace: {error}"
                );
            }
            return Err(ScriptResponse::failed(FailurePhase::LaunchFailed, &message));
        }

        crate::mxc_common::telemetry::log_network_policy_applied(
            sanitize_identity(&identity),
            crate::process_container_common::network_policy_helpers::CAPABILITIES_ENFORCEMENT_MODE,
            crate::process_container_common::network_policy_helpers::audit_egress_default(
                &request.policy,
            ),
            request
                .policy
                .network_proxy
                .address
                .as_ref()
                .map(|address| address.port as u64)
                .unwrap_or(0),
        );
        log_base_network_policy_audit(request, &identity, OperationStatus::Success, logger);

        // Hand ownership to the caller via `BaseChild`, which performs
        // sandbox/proxy teardown after the child exits. `job` is always present
        // here (we failed closed above); the `Option` and the root-only fallback
        // in `kill()` remain purely as defense-in-depth.
        Ok(BaseChild {
            process: OwnedHandle::new(pi.hProcess),
            thread: OwnedHandle::new(pi.hThread),
            pid: pi.dwProcessId,
            job: Some(job),
            stdin_write: captured_stdin_write,
            stdout_read,
            stderr_read,
            timeout_ms: get_timeout_milliseconds(request.script_timeout),
            preserve_policy: request.lifecycle.preserve_policy,
            identity,
            capture_session,
            security_environment,
            managed_capture: managed_capture.take(),
            capture_output_path,
            retain_capture_etl: capture_denials
                .as_ref()
                .is_some_and(|config| config.retain_etl),
            retained_etl_destination,
        })
    }
}

pub(crate) struct BaseProcessLaunch<'a> {
    pub(crate) command_line: &'a mut [u16],
    pub(crate) working_directory: &'a [u16],
    pub(crate) environment: Option<&'a [u16]>,
    pub(crate) inherit_handles: bool,
    pub(crate) creation_flags: PROCESS_CREATION_FLAGS,
    pub(crate) startup: &'a SecurityEnvironmentStartupInfo,
    pub(crate) process_information: &'a mut PROCESS_INFORMATION,
}

fn create_base_process(launch: BaseProcessLaunch<'_>) -> windows_core::Result<()> {
    #[cfg(test)]
    secenv::record_injected_creation_effect("launch");
    // SAFETY: all buffers and startup attributes are borrowed from live launch
    // owners; process_information is the caller's sole writable output.
    unsafe {
        CreateProcessW(
            PCWSTR::null(),
            Some(PWSTR(launch.command_line.as_mut_ptr())),
            None,
            None,
            launch.inherit_handles,
            launch.creation_flags,
            launch
                .environment
                .map(|block| block.as_ptr().cast::<c_void>()),
            PCWSTR(launch.working_directory.as_ptr()),
            &launch.startup.startup_info().StartupInfo,
            launch.process_information,
        )
    }
}

/// A BaseContainer child launched by [`BaseContainerRunner::spawn_base`].
/// `spawn_base` resumes it only after job assignment. This owns the process
/// handle, parent-side pipe ends, and per-run state it tears down once the
/// child exits.
struct BaseChild {
    process: OwnedHandle,
    thread: OwnedHandle,
    pid: u32,
    /// Job object the child is assigned to, used to tree-kill it. Always
    /// `Some` on a successfully spawned child (`spawn_base` fails closed when
    /// the job cannot be set up); the `Option` is retained so `kill()` can keep
    /// a root-only fallback as defense-in-depth.
    job: Option<UiJobObject>,
    stdin_write: Option<OwnedHandle>,
    stdout_read: Option<OwnedHandle>,
    stderr_read: Option<OwnedHandle>,
    timeout_ms: u32,
    preserve_policy: bool,
    identity: String,
    /// Live learning-mode capture session (`Some` only when `captureDenials`
    /// is configured and the OS API is available). Sealed in `run_teardown`
    /// after the child exits.
    capture_session: Option<Box<dyn CaptureSessionOps>>,
    /// Non-capture PSEC environment retained until the child exits so policy
    /// enforcement outlives the process tree.
    security_environment: Option<ProcessSecurityEnvironment>,
    /// Protected per-run ETL path and its cleanup guard.
    managed_capture: Option<ManagedCapturePath>,
    /// Resolved JSON denials deliverable path (caller-specified or a managed
    /// per-run temp file). `Some` iff `capture_session` is `Some`.
    capture_output_path: Option<PathBuf>,
    /// Whether the sealed ETL is retained after analysis.
    retain_capture_etl: bool,
    /// Where a retained ETL moves after analysis: next to a caller-specified report.
    retained_etl_destination: Option<PathBuf>,
}

impl SandboxBackend for BaseContainerRunner {
    fn network_policy_support(&self) -> NetworkPolicySupport {
        NetworkPolicySupport::ALL
    }

    fn validate(&self, request: &ExecutionRequest) -> Result<(), ScriptResponse> {
        if let Some(message) =
            Self::filesystem_path_rejection(request).and_then(|error| error.rejection_message())
        {
            return Err(ScriptResponse::rejected(&message));
        }
        validate_required_child_env(request)?;
        validate_network_policy_support(request, self.network_policy_support())?;
        if has_conflicting_proxy_identity(&request.policy) {
            return Err(ScriptResponse::rejected(
                "processContainer.network.allowedProxyPeer grants loopback access only to the \
                 specified peer and cannot be combined with \
                 network.ingress.hostLoopback='allow', which grants unrestricted host-loopback \
                 access",
            ));
        }
        // Dry-run validates the schema and policy shape without selecting or
        // probing a host capture provider.
        if request.dry_run {
            return Ok(());
        }
        if !self.request_serviceability_confirmed
            && !Self::can_backend_service_request(request).can_service_request()
        {
            return Err(ScriptResponse::unavailable(
                "the request cannot be represented by the process security environment \
                 available on this host",
            ));
        }
        if request.policy.least_privilege_mode {
            return Err(ScriptResponse::rejected(
                "the process-security-environment path cannot be combined with \
                 processContainer.leastPrivilege because it does not support LPAC tokens",
            ));
        }
        Ok(())
    }

    fn spawn(
        &mut self,
        request: &ExecutionRequest,
        logger: &mut Logger,
        stdio: StdioMode,
    ) -> Result<Box<dyn SandboxProcess>, ScriptResponse> {
        use crate::mxc_common::validator::validate_common;

        crate::process_container_common::validate_process_container_stdio(stdio)?;
        validate_common(request)?;
        self.validate(request)?;

        let child = self.spawn_base(request, logger, stdio)?;
        Ok(Box::new(BaseContainerSandboxProcess::from_child(
            child, logger,
        )))
    }

    fn diagnose_exit(&self, request: &ExecutionRequest, exit_code: i32) -> Option<String> {
        diagnose_process_exit(&request.script_code, exit_code as u32).map(|diag| diag.message)
    }
}

/// A running BaseContainer-sandboxed process exposed as a [`SandboxProcess`].
/// Owns the process handle, the parent-side pipes, and the per-run proxy /
/// sandbox state, which it tears down once the child exits.
struct BaseContainerSandboxProcess {
    process: SendOwnedHandle,
    _thread: SendOwnedHandle,
    job: Option<UiJobObject>,
    pid: u32,
    stdin: Option<PipeWriter>,
    stdout: Option<InterruptiblePipeReader>,
    stderr: Option<InterruptiblePipeReader>,
    /// Cancellers for the stdout/stderr reads, kept so the `SandboxProcess`
    /// closers can mint a [`StreamCloser`] even after the stream is taken.
    stdout_canceller: Option<PipeReadCanceller>,
    stderr_canceller: Option<PipeReadCanceller>,
    timeout_ms: u32,
    // Retained here, in addition to the optional engine telemetry wrapper, so
    // callers still receive timeout classification when telemetry is disabled.
    timeout_requested: bool,
    preserve_policy: bool,
    identity: String,
    /// Cached teardown outcome so repeated terminal waits cannot hide a
    /// capture failure after the session has been consumed.
    teardown_result: Option<Result<(), String>>,
    /// Live learning-mode capture session, moved from the `BaseChild`. Sealed
    /// in `run_teardown` once the child has exited and been reaped.
    capture_session: Option<Box<dyn CaptureSessionOps>>,
    /// Non-capture PSEC environment, closed after the child exits and is reaped.
    security_environment: Option<ProcessSecurityEnvironment>,
    /// Protected per-run ETL path and its cleanup guard.
    managed_capture: Option<ManagedCapturePath>,
    /// Resolved JSON denials deliverable path.
    capture_output_path: Option<PathBuf>,
    /// Whether the sealed ETL is retained after analysis.
    retain_capture_etl: bool,
    /// Where a retained ETL moves after analysis: next to a caller-specified report.
    retained_etl_destination: Option<PathBuf>,
    /// Capture problems found after exit that don't fail the run.
    capture_warnings: Vec<String>,
    /// Exit code of the child, recorded by `wait` before teardown so the
    /// denials summary can carry it. `None` on the `Drop`/early-exit path.
    last_exit_code: Option<i32>,
    /// Structured output published after capture teardown succeeds.
    output_metadata: Option<SandboxOutputMetadata>,
    audit_logger: Logger,
}

// SAFETY: the fields are Windows HANDLEs / handle-owning managers and owned
// strings. HANDLEs are process-global and safe to use from any single thread;
// this handle is owned exclusively by the caller, so moving it across threads
// is sound.
unsafe impl Send for BaseContainerSandboxProcess {}

impl BaseContainerSandboxProcess {
    fn from_child(mut child: BaseChild, logger: &Logger) -> Self {
        let process = SendOwnedHandle::take(&mut child.process);
        let thread = SendOwnedHandle::take(&mut child.thread);
        let stdin = child.stdin_write.take().map(PipeWriter::new);
        let stdout = child.stdout_read.take().map(InterruptiblePipeReader::new);
        let stderr = child.stderr_read.take().map(InterruptiblePipeReader::new);
        let stdout_canceller = stdout.as_ref().map(InterruptiblePipeReader::canceller);
        let stderr_canceller = stderr.as_ref().map(InterruptiblePipeReader::canceller);
        Self {
            process,
            _thread: thread,
            job: child.job.take(),
            pid: child.pid,
            stdin,
            stdout,
            stderr,
            stdout_canceller,
            stderr_canceller,
            timeout_ms: child.timeout_ms,
            timeout_requested: false,
            preserve_policy: child.preserve_policy,
            identity: sanitize_identity(&std::mem::take(&mut child.identity)).to_string(),
            teardown_result: None,
            capture_session: child.capture_session.take(),
            security_environment: child.security_environment.take(),
            managed_capture: child.managed_capture.take(),
            capture_output_path: child.capture_output_path.take(),
            retain_capture_etl: child.retain_capture_etl,
            retained_etl_destination: child.retained_etl_destination.take(),
            capture_warnings: Vec::new(),
            last_exit_code: None,
            output_metadata: None,
            audit_logger: logger.clone_diagnostic_sink(),
        }
    }

    fn audit(&self, name: AuditEventName) -> AuditEvent {
        AuditEvent::new(name)
            .str("backend", ContainmentBackend::ProcessContainer.wire_name())
            .str("identity", &self.identity)
            .str("tier", "base-container")
            .u64("pid", self.pid as u64)
    }

    fn audit_enabled(&self) -> bool {
        self.audit_logger.has_diagnostic_sink()
    }

    fn run_teardown(&mut self, allow_retention: bool) -> std::io::Result<()> {
        if let Some(result) = &self.teardown_result {
            return result.clone().map_err(std::io::Error::other);
        }
        // Seal the learning-mode ETL trace now that the child has exited and
        // been reaped (both `wait` and `Drop` kill + reap before calling this).
        // Seal the ETL, decode it into the JSON denials deliverable, and either
        // delete it or report its retained path according to the request. Any
        // seal/decode/write failure is returned through `wait()`.
        let capture_result = if let Some(session) = self.capture_session.take() {
            let managed_capture = self.managed_capture.take();
            if !allow_retention {
                let result = discard_abandoned_capture(session, managed_capture);
                self.capture_output_path.take();
                result.map(|_| None)
            } else {
                let etl_path = managed_capture
                    .as_ref()
                    .map(|capture| capture.etl_path.as_path());
                let output_path = self.capture_output_path.take();
                let exit_code = self.last_exit_code.unwrap_or(-1);
                let retain_etl = allow_retention && self.retain_capture_etl;
                let finish_result = session.finish(etl_path);
                let (mut etl_path, mut etl_directory) = managed_capture
                    .map(ManagedCapturePath::disarm)
                    .map(|(path, directory)| (Some(path), Some(directory)))
                    .unwrap_or((None, None));
                let promotion_error = if finish_result.is_ok() && retain_etl {
                    match (&etl_path, &etl_directory) {
                        (Some(etl), Some(directory)) => {
                            match promote_capture_for_retention(etl, directory) {
                                Ok((retained_etl, retained_directory)) => {
                                    etl_path = Some(retained_etl);
                                    etl_directory = Some(retained_directory);
                                    None
                                }
                                Err(error) => Some(error),
                            }
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                let (capture_result, etl_was_sealed) = match finish_result {
                    Ok(()) => (
                        match (&etl_path, &output_path) {
                            (Some(etl), Some(output)) => Self::decode_write_and_finalize(
                                &EtlDenialAnalyzer,
                                etl,
                                etl_directory.as_deref(),
                                output,
                                exit_code,
                                retain_etl,
                            )
                            .map(Some),
                            _ => finalize_capture_result(
                                Err(std::io::Error::other(
                                    "captureDenials internal output paths were not initialized",
                                )),
                                etl_path.as_deref(),
                                etl_directory.as_deref(),
                                retain_etl,
                            )
                            .map(Some),
                        },
                        true,
                    ),
                    Err(error) => (
                        finalize_capture_seal_failure(
                            std::io::Error::other(format!(
                                "captureDenials failed to finalize the denial capture: {error}"
                            )),
                            etl_path.as_deref(),
                            etl_directory.as_deref(),
                        )
                        .map(Some),
                        false,
                    ),
                };
                let capture_result = match (capture_result, self.retained_etl_destination.take()) {
                    (Ok(Some(mut metadata)), Some(destination)) if promotion_error.is_none() => {
                        self.capture_warnings
                            .extend(move_retained_etl_beside_report(
                                &mut metadata,
                                etl_directory.as_deref(),
                                &destination,
                            ));
                        Ok(Some(metadata))
                    }
                    (capture_result, _) => capture_result,
                };
                let result = match (capture_result, promotion_error) {
                    (Ok(Some(metadata)), Some(error)) => {
                        self.output_metadata = Some(SandboxOutputMetadata {
                            capture_denials: Some(metadata),
                            capture_denials_error: Some(CaptureDenialsErrorOutput {
                                message: error.to_string(),
                                etl_path: etl_path
                                    .as_deref()
                                    .map(|path| path.to_string_lossy().into_owned())
                                    .unwrap_or_default(),
                            }),
                        });
                        Err(error)
                    }
                    (Err(capture_error), Some(promotion_error)) => {
                        let error = std::io::Error::other(format!(
                            "{capture_error}; additionally {promotion_error}"
                        ));
                        if let Some(etl_path) = etl_path.as_deref() {
                            self.output_metadata = Some(SandboxOutputMetadata {
                                capture_denials: None,
                                capture_denials_error: Some(CaptureDenialsErrorOutput {
                                    message: error.to_string(),
                                    etl_path: etl_path.to_string_lossy().into_owned(),
                                }),
                            });
                        }
                        Err(error)
                    }
                    (Ok(Some(metadata)), None) => {
                        self.output_metadata = Some(SandboxOutputMetadata {
                            capture_denials: Some(metadata.clone()),
                            capture_denials_error: None,
                        });
                        Ok(Some(metadata))
                    }
                    (Err(error), None) => {
                        if let Some(metadata) = capture_output_from_cleanup_error(&error) {
                            self.output_metadata = Some(SandboxOutputMetadata {
                                capture_denials: Some(metadata.clone()),
                                capture_denials_error: None,
                            });
                        } else if retain_etl && etl_was_sealed {
                            if let Some(etl_path) = etl_path.as_deref() {
                                self.output_metadata = Some(SandboxOutputMetadata {
                                    capture_denials: None,
                                    capture_denials_error: Some(CaptureDenialsErrorOutput {
                                        message: error.to_string(),
                                        etl_path: etl_path.to_string_lossy().into_owned(),
                                    }),
                                });
                            }
                        }
                        Err(error)
                    }
                    (Ok(None), promotion_error) => promotion_error.map_or(Ok(None), Err),
                };
                result
            }
        } else {
            self.managed_capture.take();
            Ok(None)
        };
        self.security_environment.take();
        let result = capture_result
            .map(|_| ())
            .map_err(|error| error.to_string());
        self.log_teardown(&result);
        self.teardown_result = Some(result.clone());
        result.map_err(std::io::Error::other)
    }

    fn log_teardown(&mut self, capture_result: &Result<(), String>) {
        if !self.audit_enabled() && !crate::mxc_common::telemetry::is_active() {
            return;
        }
        let (status, skip_reason) =
            base_container_teardown_status(capture_result.is_err(), false, self.preserve_policy);
        crate::mxc_common::telemetry::log_sandbox_torn_down(
            &self.identity,
            status.as_str(),
            "firewall_rules_removed=0,bfs_removed=false,proxy_stopped=false,\
             container_released=false",
        );
        if self.audit_enabled() {
            let mut record = self
                .audit(AuditEventName::SandboxTornDown)
                .str("status", status.as_str())
                .u64("firewall_rules_removed", 0)
                .bool("firewall_removal_ok", true)
                .bool("bfs_removed", false)
                .bool("proxy_stopped", false)
                .bool("preserve_policy", self.preserve_policy)
                .bool("container_released", false);
            if let Some(reason) = skip_reason {
                record = record.str("skip_reason", reason.as_str());
            }
            self.audit_logger.log_audit_event(&record);
        }
    }

    fn kill_process_tree(&mut self) -> std::io::Result<()> {
        if let Some(job) = &self.job {
            if let Err(error) = job.terminate_raw(u32::MAX) {
                self.record_kill_failure(KillMethod::TerminateJobObject, &error);
                return Err(std::io::Error::other(format!(
                    "TerminateJobObject: {error}"
                )));
            }
            if let Err(drain_warning) = job.wait_for_empty() {
                write_stderr_line_best_effort(format_args!(
                    "sandbox job did not fully drain within the teardown window \
                     (continuing): {drain_warning}"
                ));
            }
        } else if let Err(error) = unsafe { TerminateProcess(self.process.get(), u32::MAX) } {
            self.record_kill_failure(KillMethod::TerminateProcess, &error);
            return Err(std::io::Error::other(format!("TerminateProcess: {error}")));
        }
        Ok(())
    }

    fn record_kill_failure(&mut self, method: KillMethod, error: &windows::core::Error) {
        crate::mxc_common::telemetry::log_process_event(
            &self.identity,
            self.pid,
            crate::mxc_common::telemetry::ProcessEvent::KillFailed(method.as_str(), error.code().0),
        );
        if self.audit_enabled() {
            let record = self
                .audit(AuditEventName::ProcessKillFailed)
                .str("kill_method", method.as_str())
                .i64("error_code", error.code().0 as i64);
            self.audit_logger.log_audit_event(&record);
        }
    }

    fn timeout_result(&mut self) -> std::io::Result<i32> {
        crate::mxc_common::telemetry::log_process_event(
            &self.identity,
            self.pid,
            crate::mxc_common::telemetry::ProcessEvent::TimedOut(self.timeout_ms as u64),
        );
        if self.audit_enabled() {
            let record = self
                .audit(AuditEventName::ProcessTimedOut)
                .u64("timeout_ms", self.timeout_ms as u64);
            self.audit_logger.log_audit_event(&record);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("script timed out after {}ms", self.timeout_ms),
        ))
    }

    fn terminate_and_reap(&mut self) -> std::io::Result<()> {
        self.kill_process_tree()?;
        unsafe {
            match WaitForSingleObject(self.process.get(), u32::MAX) {
                WAIT_OBJECT_0 => Ok(()),
                status => Err(std::io::Error::other(format!(
                    "WaitForSingleObject(process) returned {status:?}"
                ))),
            }
        }
    }

    /// Decodes a sealed capture into the JSON denials document at `output_path`.
    fn decode_and_write_denials(
        analyzer: &dyn CaptureDenialAnalyzer,
        etl_path: &std::path::Path,
        output_path: &std::path::Path,
        exit_code: i32,
    ) -> std::io::Result<CaptureDenialsOutput> {
        let analysis = analyzer.analyze_capture(etl_path).map_err(|error| {
            std::io::Error::other(format!(
                "captureDenials failed to decode denials ETL: {error}"
            ))
        })?;
        write_capture_denials_document(analysis, exit_code, output_path)
    }

    fn decode_write_and_finalize(
        analyzer: &dyn CaptureDenialAnalyzer,
        etl_path: &Path,
        etl_directory: Option<&Path>,
        output_path: &Path,
        exit_code: i32,
        retain_etl: bool,
    ) -> std::io::Result<CaptureDenialsOutput> {
        finalize_capture_result(
            Self::decode_and_write_denials(analyzer, etl_path, output_path, exit_code),
            Some(etl_path),
            etl_directory,
            retain_etl,
        )
    }
}

fn finalize_capture_result(
    capture_result: std::io::Result<CaptureDenialsOutput>,
    etl_path: Option<&Path>,
    etl_directory: Option<&Path>,
    retain_etl: bool,
) -> std::io::Result<CaptureDenialsOutput> {
    if retain_etl {
        let Some(etl_path) = etl_path else {
            return capture_result;
        };
        let retained_path = etl_path.to_string_lossy().into_owned();
        return capture_result
            .map(|mut output| {
                output.etl_path = Some(retained_path);
                output
            })
            .map_err(|error| {
                std::io::Error::other(format!(
                    "{error}; retained ETL file at {}",
                    etl_path.display()
                ))
            });
    }

    combine_capture_output_and_cleanup_results(
        capture_result,
        etl_path
            .map(|path| remove_managed_capture_path(path, etl_directory))
            .unwrap_or(Ok(())),
    )
}

/// Moves a retained ETL next to the caller's report after the report is
/// written from the protected copy, returning any warnings. If the move fails,
/// the ETL stays in the retained store, where `etlPath` still points.
fn move_retained_etl_beside_report(
    output: &mut CaptureDenialsOutput,
    retained_directory: Option<&Path>,
    destination: &Path,
) -> Vec<String> {
    let Some(source) = output.etl_path.as_deref().map(PathBuf::from) else {
        return Vec::new();
    };
    let mut warnings = Vec::new();
    if link_owner_only_file(&source, destination).is_ok() {
        if let Err(error) = std::fs::remove_file(&source) {
            warnings.push(format!(
                "captureDenials could not remove the retained ETL {} after linking it next to the report: {error}",
                source.display()
            ));
        }
    } else {
        match relocate_output_file(
            "captureDenials",
            "ETL",
            &source,
            destination,
            OutputAccess::OwnerOnly,
        ) {
            Ok(outcome) => warnings.extend(
                outcome
                    .into_cleanup_warnings()
                    .into_iter()
                    .map(|warning| format!("captureDenials {warning}")),
            ),
            Err(error) => {
                return vec![format!(
                    "captureDenials left the ETL at {} instead of next to the report: {error}",
                    source.display()
                )]
            }
        }
    }
    output.etl_path = Some(destination.to_string_lossy().into_owned());
    if let Some(directory) = retained_directory {
        match std::fs::remove_dir(directory) {
            Err(error)
                if !matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
                ) =>
            {
                warnings.push(format!(
                    "captureDenials could not remove the empty retained run folder {}: {error}",
                    directory.display()
                ));
            }
            _ => {}
        }
    }
    warnings
}

/// Same-volume destinations get a hard link to the trace after it is made
/// owner-only, so nothing is copied and no partial file appears next to the
/// report. A hard link never replaces an existing file.
fn link_owner_only_file(source: &Path, destination: &Path) -> std::io::Result<()> {
    crate::mxc_common::filesystem_security::set_owner_only_dacl(source, false)
        .map_err(std::io::Error::other)?;
    std::fs::hard_link(source, destination)
}

fn combine_capture_output_and_cleanup_results(
    capture_result: std::io::Result<CaptureDenialsOutput>,
    cleanup_result: std::io::Result<()>,
) -> std::io::Result<CaptureDenialsOutput> {
    match (capture_result, cleanup_result) {
        (Ok(output), Ok(())) => Ok(output),
        (Ok(output), Err(cleanup_error)) => Err(std::io::Error::other(CaptureCleanupError {
            output,
            cleanup_message: cleanup_error.to_string(),
        })),
        (Err(capture_error), Ok(())) => Err(capture_error),
        (Err(capture_error), Err(cleanup_error)) => Err(std::io::Error::other(format!(
            "{capture_error}; additionally failed to clean up the internal ETL: {cleanup_error}"
        ))),
    }
}

fn capture_output_from_cleanup_error(error: &std::io::Error) -> Option<&CaptureDenialsOutput> {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<CaptureCleanupError>())
        .map(|error| &error.output)
}

fn finalize_capture_seal_failure<T>(
    capture_error: std::io::Error,
    etl_path: Option<&Path>,
    etl_directory: Option<&Path>,
) -> std::io::Result<T> {
    combine_capture_and_cleanup_results(
        Err(capture_error),
        etl_path
            .map(|path| remove_managed_capture_path(path, etl_directory))
            .unwrap_or(Ok(())),
    )
}

fn discard_abandoned_capture(
    session: Box<dyn CaptureSessionOps>,
    managed_capture: Option<ManagedCapturePath>,
) -> std::io::Result<()> {
    let result = session.finish(None).map_err(|error| {
        std::io::Error::other(format!(
            "captureDenials failed to discard the abandoned denial capture: {error}"
        ))
    });
    drop(managed_capture);
    result
}

fn remove_managed_capture_path(path: &Path, directory: Option<&Path>) -> std::io::Result<()> {
    let file_result = remove_internal_capture_file(path);
    let directory_result = match directory {
        Some(directory) => match std::fs::remove_dir(directory) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(std::io::Error::other(format!(
                "captureDenials failed to remove internal ETL directory {}: {error}",
                directory.display()
            ))),
        },
        None => Ok(()),
    };
    match (file_result, directory_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(file_error), Err(directory_error)) => Err(std::io::Error::other(format!(
            "{file_error}; additionally {directory_error}"
        ))),
    }
}

fn base_container_teardown_status(
    capture_failed: bool,
    destroy_on_exit: bool,
    preserve_policy: bool,
) -> (TeardownStatus, Option<TeardownSkipReason>) {
    if capture_failed {
        (TeardownStatus::Failure, None)
    } else if preserve_policy {
        (
            TeardownStatus::Skipped,
            Some(TeardownSkipReason::PreservePolicy),
        )
    } else if destroy_on_exit {
        (
            TeardownStatus::Skipped,
            Some(TeardownSkipReason::CleanupNotImplemented),
        )
    } else {
        (TeardownStatus::Success, None)
    }
}

impl SandboxProcess for BaseContainerSandboxProcess {
    fn warnings(&self) -> Vec<String> {
        self.capture_warnings.clone()
    }

    fn output_metadata(&self) -> Option<&SandboxOutputMetadata> {
        self.output_metadata.as_ref()
    }

    fn take_native_stdio(&mut self) -> std::io::Result<Option<NativeStdio>> {
        let stdio = duplicate_and_take_native_stdio(
            &mut self.stdin,
            &mut self.stdout,
            &mut self.stderr,
            |stream| stream.try_clone_owned_handle(),
            |stream| stream.try_clone_owned_handle(),
            |stream| stream.try_clone_owned_handle(),
        )?;
        if stdio.is_some() {
            self.stdout_canceller.take();
            self.stderr_canceller.take();
        }
        Ok(stdio)
    }

    fn take_stdin(&mut self) -> Option<Box<dyn std::io::Write + Send>> {
        take_boxed_write(&mut self.stdin)
    }

    fn take_stdout(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        take_boxed_read(&mut self.stdout)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        take_boxed_read(&mut self.stderr)
    }

    fn stdout_closer(&self) -> Option<Box<dyn StreamCloser>> {
        boxed_closer(&self.stdout_canceller)
    }

    fn stderr_closer(&self) -> Option<Box<dyn StreamCloser>> {
        boxed_closer(&self.stderr_canceller)
    }

    fn try_wait(&mut self) -> std::io::Result<Option<i32>> {
        match unsafe { WaitForSingleObject(self.process.get(), 0) } {
            WAIT_OBJECT_0 => {
                let mut code: u32 = 0;
                if unsafe { GetExitCodeProcess(self.process.get(), &mut code) }.is_err() {
                    return Err(std::io::Error::other("GetExitCodeProcess failed"));
                }
                // Keep polling non-blocking and independent of captureDenials.
                // `wait()` or `Drop` owns descendant termination and capture
                // finalization after the root exit becomes observable.
                if self.timeout_requested {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "sandbox execution timed out",
                    ))
                } else {
                    Ok(Some(code as i32))
                }
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(std::io::Error::other("WaitForSingleObject failed")),
        }
    }

    fn id(&self) -> u32 {
        self.pid
    }

    fn kill(&mut self) -> std::io::Result<()> {
        // Tree-kill via the job object when the child was successfully assigned
        // to one; otherwise fall back to terminating the root process.
        self.kill_process_tree()
    }

    fn kill_for_timeout(&mut self) -> std::io::Result<()> {
        self.timeout_requested = true;
        self.kill_process_tree()
    }

    fn wait(&mut self) -> std::io::Result<i32> {
        // Close our copy of any not-taken stdin so the child sees EOF and can
        // exit reliably (an interactive command would otherwise block waiting
        // for input).
        self.stdin.take();

        // Drain (and discard) any not-taken streams concurrently to avoid the
        // child blocking on a full pipe buffer.
        let stdout_thread = spawn_discard(self.stdout.take());
        let stderr_thread = spawn_discard(self.stderr.take());

        let result = match unsafe { WaitForSingleObject(self.process.get(), self.timeout_ms) } {
            WAIT_OBJECT_0 => {
                let mut code: u32 = 0;
                if unsafe { GetExitCodeProcess(self.process.get(), &mut code) }.is_err() {
                    Err(std::io::Error::other("GetExitCodeProcess failed"))
                } else if self.timeout_requested {
                    self.timeout_result()
                } else {
                    let exit_code = code as i32;
                    crate::mxc_common::telemetry::log_process_event(
                        &self.identity,
                        self.pid,
                        crate::mxc_common::telemetry::ProcessEvent::Exited(exit_code),
                    );
                    if self.audit_enabled() {
                        let record = self
                            .audit(AuditEventName::ProcessExited)
                            .i64("exit_code", exit_code as i64);
                        self.audit_logger.log_audit_event(&record);
                    }
                    Ok(exit_code)
                }
            }
            WAIT_TIMEOUT => self.timeout_result(),
            _ => Err(std::io::Error::other("WaitForSingleObject failed")),
        };

        // Tree-kill (the job when assigned, else the root) so any backgrounded
        // descendant dies *before* `run_teardown()` stops the proxy / sandbox
        // enforcement — upholding the same invariant as `Drop`. The foreground
        // child has already exited on the success path; on a timeout or wait
        // failure this also terminates it. Then reap the root before releasing
        // the pipe drains — and killing the tree closes the descendant's pipe
        // write-ends, so the drains can finish.
        let termination_result = self.terminate_and_reap();
        cancel_and_join_discard(stdout_thread, &self.stdout_canceller);
        cancel_and_join_discard(stderr_thread, &self.stderr_canceller);
        termination_result?;
        // Record the child's exit code so `run_teardown` can stamp it into the
        // denials summary. On a timeout / wait failure there is no exit code.
        self.last_exit_code = result.as_ref().ok().copied();
        let teardown_result = self.run_teardown(true);
        combine_process_and_teardown_results(result, teardown_result)
    }
}

impl Drop for BaseContainerSandboxProcess {
    fn drop(&mut self) {
        // Kill and reap before tearing down proxy / sandbox state, so an
        // abandoned-but-running sandbox cannot outlive its enforcement (or
        // leak as an orphan).
        if let Err(error) = self.terminate_and_reap() {
            write_stderr_line_best_effort(format_args!(
                "failed to terminate sandbox process tree during drop: {error}"
            ));
            return;
        }
        // A dropped handle has no observer for output metadata, so retaining
        // its ETL would leave a sensitive artifact with no discoverable owner.
        // If wait already attempted teardown, it already reported any failure.
        if self.teardown_result.is_none() {
            if let Err(error) = self.run_teardown(false) {
                write_stderr_line_best_effort(format_args!(
                    "captureDenials teardown failed during drop: {error}"
                ));
            }
        }
    }
}

struct ManagedCapturePath {
    directory: PathBuf,
    etl_path: PathBuf,
    armed: bool,
}

impl ManagedCapturePath {
    fn disarm(mut self) -> (PathBuf, PathBuf) {
        self.armed = false;
        (
            std::mem::take(&mut self.etl_path),
            std::mem::take(&mut self.directory),
        )
    }
}

impl Drop for ManagedCapturePath {
    fn drop(&mut self) {
        if self.armed {
            let _ = remove_managed_capture_path(&self.etl_path, Some(&self.directory));
        }
    }
}

fn managed_capture_output_path(retain_etl: bool) -> Result<ManagedCapturePath, ScriptResponse> {
    let capture_root = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .map(PathBuf::from)
                .map(|profile| profile.join("AppData").join("Local"))
        })
        .map(|local_app_data| {
            local_app_data
                .join("Microsoft")
                .join("MXC")
                .join("capture-denials")
        });
    if let Some(root) = &capture_root {
        remove_expired_retained_captures(
            &root.join(crate::process_container_common::capture_output::RETAINED_CAPTURE_DIR_NAME),
        );
    }

    if !retain_etl {
        return managed_capture_output_path_in(
            &std::env::temp_dir(),
            "mxc_capture_denials_",
            false,
        );
    }

    let root = capture_root.ok_or_else(|| {
        ScriptResponse::error(
            "captureDenials could not resolve LOCALAPPDATA for protected ETL storage",
        )
    })?;
    managed_capture_output_path_in(&root.join("working"), "", true)
}

fn remove_expired_retained_captures(retained_root: &Path) {
    if let Ok(false) = retained_root.try_exists() {
        return;
    }
    let warn = |path: &Path, error: &dyn std::fmt::Display| {
        write_stderr_line_best_effort(format_args!(
            "captureDenials could not expire retained ETLs at {}: {error}",
            path.display()
        ));
    };
    let retained_root = match crate::mxc_common::filesystem_security::lock_owner_only_directory_path(
        retained_root,
        &[],
        0,
    ) {
        Ok(root) => root,
        Err(error) => return warn(retained_root, &error),
    };
    let entries = match std::fs::read_dir(retained_root.path()) {
        Ok(entries) => entries,
        Err(error) => return warn(retained_root.path(), &error),
    };
    let expired = |path: &Path| {
        std::fs::symlink_metadata(path)
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age >= RETAINED_CAPTURE_MAX_AGE)
    };
    for entry in entries.flatten() {
        if !expired(&entry.path().join("capture.etl")) {
            continue;
        }
        let Ok(run) = crate::mxc_common::filesystem_security::lock_owner_only_directory_path(
            retained_root.path(),
            &[entry.file_name().as_os_str()],
            0,
        ) else {
            continue;
        };
        let etl = run.path().join("capture.etl");
        if expired(&etl) {
            match std::fs::remove_file(&etl) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => warn(&etl, &error),
                _ => {}
            }
        }
    }
}

fn promote_capture_for_retention(
    etl_path: &Path,
    directory: &Path,
) -> std::io::Result<(PathBuf, PathBuf)> {
    let working_root = directory
        .parent()
        .ok_or_else(|| std::io::Error::other("captureDenials working directory has no parent"))?;
    let capture_root = working_root
        .parent()
        .ok_or_else(|| std::io::Error::other("captureDenials working root has no parent"))?;
    let retained_root = capture_root
        .join(crate::process_container_common::capture_output::RETAINED_CAPTURE_DIR_NAME);
    std::fs::create_dir_all(&retained_root)?;
    crate::mxc_common::filesystem_security::set_owner_only_dacl(&retained_root, true)
        .map_err(std::io::Error::other)?;
    let directory_name = directory.file_name().ok_or_else(|| {
        std::io::Error::other("captureDenials working directory has no file name")
    })?;
    let retained_directory = retained_root.join(directory_name);
    std::fs::rename(directory, &retained_directory).map_err(|error| {
        std::io::Error::other(format!(
            "captureDenials failed to move sealed ETL into retained storage: {error}; retained ETL file remains at {}",
            etl_path.display()
        ))
    })?;
    Ok((
        retained_directory.join(
            etl_path
                .file_name()
                .unwrap_or_else(|| std::ffi::OsStr::new("capture.etl")),
        ),
        retained_directory,
    ))
}

fn managed_capture_output_path_in(
    root: &Path,
    directory_prefix: &str,
    secure_root: bool,
) -> Result<ManagedCapturePath, ScriptResponse> {
    if secure_root {
        std::fs::create_dir_all(root).map_err(|error| {
            ScriptResponse::error(&format!(
                "captureDenials failed to create ETL root {}: {error}",
                root.display()
            ))
        })?;
        crate::mxc_common::filesystem_security::set_owner_only_dacl(root, true).map_err(
            |error| {
                ScriptResponse::error(&format!(
                    "captureDenials failed to secure ETL root {}: {error}",
                    root.display()
                ))
            },
        )?;
    }

    for _ in 0..8 {
        let suffix = random_capture_suffix().map_err(|error| ScriptResponse::error(&error))?;
        let directory = root.join(format!("{directory_prefix}{}_{suffix}", std::process::id()));
        match std::fs::create_dir(&directory) {
            Ok(()) => {
                if let Err(error) =
                    crate::mxc_common::filesystem_security::set_owner_only_dacl(&directory, true)
                {
                    let _ = std::fs::remove_dir(&directory);
                    return Err(ScriptResponse::error(&format!(
                        "captureDenials failed to secure ETL directory {}: {error}",
                        directory.display()
                    )));
                }
                return Ok(ManagedCapturePath {
                    etl_path: directory.join("capture.etl"),
                    directory,
                    armed: true,
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(ScriptResponse::error(&format!(
                    "captureDenials failed to create ETL directory {}: {error}",
                    directory.display()
                )));
            }
        }
    }

    Err(ScriptResponse::error(
        "captureDenials failed to allocate a unique protected ETL directory",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::learning_mode_core::{
        capture_diagnostics::CaptureVerboseLoggingSummary, AccessType, AnalysisResult,
        AnalyzeError, DenialsDocument, DeniedResource, ResourceType,
    };
    use crate::mxc_common::models::{
        BaseProcessUiConfig, ClipboardPolicy, ContainerPolicy, ContainmentBackend, NetworkAction,
        NetworkCidr, NetworkEgressPolicy, NetworkIngressPolicy, NetworkPeer, NetworkPort,
        NetworkProtocol, NetworkRule, ProxyAddress, ProxyConfig, UiPolicy,
    };
    use crate::mxc_common::mxc_error::MxcErrorCode;
    use crate::mxc_common::network_parser::{parse_network_policy, NetworkSections};
    use crate::mxc_common::ui_policy::EffectiveUiRestrictions;
    use crate::mxc_common::wire;
    use crate::process_container_common::job_object::to_job_object_uilimit_mask;
    use crate::process_security_environment_spec::process_security_environment_layout as psec_layout;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A host that does not implement the baseline contract cannot be fixed by
    /// rewriting the request; a version raised by a requested feature can.
    #[test]
    fn an_unsupported_psec_version_is_rejected() {
        let plain = ExecutionRequest::default();
        let baseline = BaseContainerRunner::unsupported_psec_version_response(
            &plain,
            SecurityEnvironmentVersion::V1_0,
        );
        assert_eq!(baseline.failure_phase, FailurePhase::Rejected);
        assert_eq!(baseline.error_message, PSEC_BASELINE_UNSUPPORTED_MSG);

        let enumerate = ExecutionRequest {
            policy: ContainerPolicy {
                enumerate_paths: vec![r"C:\project".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        let raised = BaseContainerRunner::unsupported_psec_version_response(
            &enumerate,
            SecurityEnvironmentVersion::V1_1,
        );
        assert_eq!(raised.failure_phase, FailurePhase::Rejected);
        assert_eq!(raised.error_message, PSEC_ENUMERATE_PATHS_UNSUPPORTED_MSG);
    }

    #[test]
    fn native_capture_probe_requires_base_container_and_complete_learning_mode_abi() {
        assert!(!BaseContainerRunner::native_capture_available_with(
            false,
            || panic!("Learning Mode must not be probed when PSEC is unavailable")
        ));
        assert!(!BaseContainerRunner::native_capture_available_with(
            true,
            || false
        ));
        assert!(BaseContainerRunner::native_capture_available_with(
            true,
            || true
        ));
    }

    #[test]
    fn basecontainer_network_audit_records_proxyless_proxy_and_setup_failure() {
        for (default, proxy_port, status, expected_default) in [
            (NetworkAction::Deny, None, OperationStatus::Success, "block"),
            (
                NetworkAction::Allow,
                None,
                OperationStatus::Success,
                "allow",
            ),
            (
                NetworkAction::Deny,
                Some(8080),
                OperationStatus::Success,
                "block",
            ),
            (
                NetworkAction::Deny,
                Some(8080),
                OperationStatus::Failure,
                "block",
            ),
            (NetworkAction::Deny, None, OperationStatus::Failure, "block"),
        ] {
            let mut request = ExecutionRequest::default();
            request.policy.network_egress = Some(NetworkEgressPolicy {
                default,
                ..Default::default()
            });
            request.policy.network_proxy.address =
                proxy_port.map(|port| ProxyAddress::new("127.0.0.1".to_string(), port));
            let directory = tempfile::tempdir().expect("tempdir");
            let path = directory.path().join("network-audit.log");
            let mut logger = Logger::new(crate::mxc_common::logger::Mode::Buffer);
            logger.enable_file_sink(&path).expect("diagnostic sink");

            log_base_network_policy_audit(
                &request,
                "<process-security-environment>",
                status,
                &mut logger,
            );
            drop(logger);

            let output = std::fs::read_to_string(&path).expect("read audit");
            let (_, json) = output
                .trim_end()
                .split_once("] ")
                .expect("timestamped audit record");
            let record: serde_json::Value = serde_json::from_str(json).expect("valid JSON");
            assert_eq!(output.lines().count(), 1);
            assert_eq!(
                record,
                serde_json::json!({
                    "event": "mxc.NetworkPolicyApplied",
                    "backend": "processcontainer",
                    "identity": "redacted",
                    "tier": "base-container",
                    "enforcement_mode": "capabilities",
                    "default_policy": expected_default,
                    "proxy_port": proxy_port.unwrap_or(0),
                    "firewall_rules_created": 0,
                    "firewall_applied": false,
                    "status": status.as_str(),
                })
            );
        }
    }

    fn enumerate_request() -> ExecutionRequest {
        let mut request = ExecutionRequest::default();
        request.policy.enumerate_paths = vec!["C:\\tools".to_string()];
        request.policy.network_ingress = Some(crate::mxc_common::models::NetworkIngressPolicy {
            default: NetworkAction::Deny,
            host_loopback: NetworkAction::Deny,
        });
        request
    }

    fn host_loopback_request() -> ExecutionRequest {
        let mut request = ExecutionRequest::default();
        request.policy.network_ingress = Some(crate::mxc_common::models::NetworkIngressPolicy {
            default: NetworkAction::Allow,
            host_loopback: NetworkAction::Allow,
        });
        request
    }

    struct FakeCaptureSession {
        finish_error: Option<(&'static str, i32)>,
        finish_calls: Arc<AtomicUsize>,
    }

    impl CaptureSessionOps for FakeCaptureSession {
        fn environment(&self) -> HANDLE {
            HANDLE(std::ptr::dangling_mut())
        }

        fn finish(
            self: Box<Self>,
            _output_path: Option<&std::path::Path>,
        ) -> Result<(), crate::learning_mode_windows::LearningModeError> {
            self.finish_calls.fetch_add(1, Ordering::SeqCst);
            match self.finish_error {
                Some((function, code)) => Err(
                    crate::learning_mode_windows::LearningModeError::HResultCall { function, code },
                ),
                None => Ok(()),
            }
        }
    }

    struct FakeCaptureFactory {
        trace_sources: LearningModeTraceSources,
        begin_error: Option<(&'static str, i32)>,
        finish_error: Option<(&'static str, i32)>,
        begin_calls: AtomicUsize,
        finish_calls: Arc<AtomicUsize>,
    }

    impl CaptureSessionFactory for FakeCaptureFactory {
        fn trace_sources(
            &self,
        ) -> Result<LearningModeTraceSources, crate::learning_mode_windows::LearningModeError>
        {
            Ok(self.trace_sources)
        }

        fn begin(
            &self,
            _sandbox_specification: &[u8],
            _flags: u32,
        ) -> Result<Box<dyn CaptureSessionOps>, CreationError> {
            self.begin_calls.fetch_add(1, Ordering::SeqCst);
            if let Some((function, code)) = self.begin_error {
                return Err(
                    crate::learning_mode_windows::LearningModeError::HResultCall { function, code }
                        .into(),
                );
            }
            Ok(Box::new(FakeCaptureSession {
                finish_error: self.finish_error,
                finish_calls: Arc::clone(&self.finish_calls),
            }))
        }
    }

    fn fake_capture_factory() -> Arc<FakeCaptureFactory> {
        Arc::new(FakeCaptureFactory {
            trace_sources: LearningModeTraceSources::AccessAndNetwork,
            begin_error: None,
            finish_error: None,
            begin_calls: AtomicUsize::new(0),
            finish_calls: Arc::new(AtomicUsize::new(0)),
        })
    }

    impl BaseContainerRunner {
        fn build_process_security_environment_spec(request: &ExecutionRequest) -> Vec<u8> {
            let version = Self::choose_min_required_psec_version_for_request(request);
            Self::with_capture_factory(fake_capture_factory())
                .build_capture_aware_security_environment_spec(request, version)
                .unwrap()
                .0
        }
    }

    struct FakeAnalyzer {
        result: Result<AnalysisResult, &'static str>,
    }

    impl CaptureDenialAnalyzer for FakeAnalyzer {
        fn analyze_capture(&self, _source_path: &Path) -> Result<CaptureAnalysis, AnalyzeError> {
            match &self.result {
                Ok(result) => Ok(CaptureAnalysis {
                    denials: result.denials.clone(),
                    denied_resources_truncated: result.denied_resources_truncated,
                    verbose_logging: result.verbose_logging.clone(),
                    network_verbose_logging: CaptureVerboseLoggingSummary::default(),
                }),
                Err(message) => Err(AnalyzeError::Decode((*message).to_string())),
            }
        }
    }

    fn expected_mask(r: EffectiveUiRestrictions) -> u64 {
        to_job_object_uilimit_mask(&r) as u64
    }

    #[test]
    fn managed_capture_paths_are_unique_per_run() {
        let parent = tempfile::tempdir().expect("temp parent");
        let root = parent.path().join("capture-denials");
        let first = managed_capture_output_path_in(&root, "", true).expect("first path");
        let second = managed_capture_output_path_in(&root, "", true).expect("second path");
        let first_directory = first.directory.clone();
        let second_directory = second.directory.clone();

        assert_ne!(first.directory, second.directory);
        assert_eq!(first.etl_path.parent(), Some(first.directory.as_path()));
        assert_eq!(second.etl_path.parent(), Some(second.directory.as_path()));
        assert_eq!(
            first.etl_path.extension().and_then(|ext| ext.to_str()),
            Some("etl")
        );
        assert!(
            crate::mxc_common::filesystem_security::owner_is_self(&first.directory)
                .expect("read managed directory owner")
        );
        drop(first);
        drop(second);
        assert!(!first_directory.exists());
        assert!(!second_directory.exists());
    }

    #[test]
    fn retained_capture_moves_out_of_working_storage() {
        let parent = tempfile::tempdir().expect("temp parent");
        let working = parent.path().join("capture-denials").join("working");
        let directory = working.join("1234_abcd");
        std::fs::create_dir_all(&directory).expect("working directory");
        let etl_path = directory.join("capture.etl");
        std::fs::write(&etl_path, b"fake etl").expect("seed ETL");

        let (retained_etl, retained_directory) =
            promote_capture_for_retention(&etl_path, &directory).expect("promote capture");
        let retained_root = parent.path().join("capture-denials").join("retained");

        assert!(!directory.exists());
        assert_eq!(retained_directory.parent(), Some(retained_root.as_path()));
        assert_eq!(
            std::fs::read(retained_etl).expect("read retained ETL"),
            b"fake etl"
        );
    }

    fn set_age(path: &Path, days: u64) {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .access_mode(windows::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES.0)
            .custom_flags(windows::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)
            .expect("open for timestamp")
            .set_modified(
                std::time::SystemTime::now() - std::time::Duration::from_secs(days * 24 * 60 * 60),
            )
            .expect("set age");
    }

    fn seed_aged_etl(etl: &Path, days: u64) {
        seed_unprotected_aged_etl(etl, days);
        crate::mxc_common::filesystem_security::set_owner_only_dacl(etl.parent().unwrap(), true)
            .expect("protect run directory");
    }

    fn seed_unprotected_aged_etl(etl: &Path, days: u64) {
        std::fs::create_dir_all(etl.parent().unwrap()).expect("run directory");
        std::fs::write(etl, b"fake etl").expect("seed ETL");
        set_age(etl, days);
    }

    #[test]
    fn expired_retained_captures_are_removed() {
        let retained_root = tempfile::tempdir().expect("retained root");
        let expired = retained_root
            .path()
            .join("1234_expired")
            .join("capture.etl");
        let kept = retained_root.path().join("1234_kept").join("capture.etl");
        seed_aged_etl(&expired, 8);
        seed_aged_etl(&kept, 6);
        let report = expired.with_file_name("denials.json");
        std::fs::write(&report, b"{}").expect("seed report");
        let lone = retained_root.path().join("1234_lone").join("capture.etl");
        seed_aged_etl(&lone, 8);
        let empty = retained_root.path().join("1234_empty");
        std::fs::create_dir(&empty).expect("empty run directory");
        set_age(&empty, 8);
        let unprotected = retained_root
            .path()
            .join("1234_unprotected")
            .join("capture.etl");
        seed_unprotected_aged_etl(&unprotected, 8);

        remove_expired_retained_captures(retained_root.path());

        assert!(!expired.exists());
        assert!(report.is_file());
        assert!(!lone.exists());
        assert!(lone.parent().unwrap().is_dir());
        assert!(empty.is_dir());
        assert!(unprotected.is_file());
        assert_eq!(std::fs::read(kept).expect("read kept ETL"), b"fake etl");
    }

    #[test]
    fn expired_capture_cleanup_does_not_follow_junctions() {
        let parent = tempfile::tempdir().expect("temp parent");
        let outside = parent.path().join("outside");
        let outside_etl = outside.join("1234_expired").join("capture.etl");
        seed_aged_etl(&outside_etl, 30);
        let junction = |link: &Path, target: &Path| {
            let output = std::process::Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .expect("run mklink");
            assert!(
                output.status.success(),
                "junction fixture failed: {output:?}"
            );
        };
        let retained_root = parent.path().join("retained");
        let real_etl = retained_root.join("1234_real").join("capture.etl");
        seed_aged_etl(&real_etl, 30);
        junction(
            &retained_root.join("1234_junction"),
            &outside.join("1234_expired"),
        );
        junction(&real_etl.with_file_name("nested"), &outside);
        let junctioned_root = parent.path().join("junctioned");
        junction(&junctioned_root, &outside);

        remove_expired_retained_captures(&retained_root);
        remove_expired_retained_captures(&junctioned_root);

        assert!(!real_etl.exists());
        assert!(outside_etl.is_file());
    }

    #[test]
    fn retained_etl_moves_beside_the_report() {
        let parent = tempfile::tempdir().expect("temp parent");
        let run = parent.path().join("retained").join("1234_abcd");
        let etl = run.join("capture.etl");
        seed_aged_etl(&etl, 0);
        let original = file_id(&etl);
        let destination = parent.path().join("denials.1234_abcd.trace.etl");
        let mut output = capture_output_with_etl(&etl);

        let warnings = move_retained_etl_beside_report(&mut output, Some(&run), &destination);

        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            output.etl_path.as_deref().map(Path::new),
            Some(destination.as_path())
        );
        assert_eq!(
            file_id(&destination),
            original,
            "same volume moves link, not copy"
        );
        assert_eq!(std::fs::read(&destination).expect("read ETL"), b"fake etl");
        assert!(crate::mxc_common::filesystem_security::has_owner_only_dacl(
            &destination
        ));
        assert!(!run.exists());
    }

    fn file_id(path: &Path) -> (u32, u32, u32) {
        use std::os::windows::io::AsRawHandle;
        let file = std::fs::File::open(path).expect("open for file id");
        let mut information =
            windows::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION::default();
        unsafe {
            windows::Win32::Storage::FileSystem::GetFileInformationByHandle(
                HANDLE(file.as_raw_handle()),
                &mut information,
            )
        }
        .expect("read file id");
        (
            information.dwVolumeSerialNumber,
            information.nFileIndexHigh,
            information.nFileIndexLow,
        )
    }

    #[test]
    fn retained_etl_stays_in_the_store_when_it_cannot_move() {
        let parent = tempfile::tempdir().expect("temp parent");
        let run = parent.path().join("retained").join("1234_abcd");
        let etl = run.join("capture.etl");
        seed_aged_etl(&etl, 0);
        let destination = parent.path().join("denials.1234_abcd.trace.etl");
        std::fs::write(&destination, b"existing").expect("seed destination");
        let mut output = capture_output_with_etl(&etl);

        let warnings = move_retained_etl_beside_report(&mut output, Some(&run), &destination);

        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains(&etl.to_string_lossy().into_owned()));
        assert_eq!(
            output.etl_path.as_deref().map(Path::new),
            Some(etl.as_path())
        );
        assert_eq!(std::fs::read(&etl).expect("read ETL"), b"fake etl");
        assert_eq!(
            std::fs::read(&destination).expect("read destination"),
            b"existing"
        );
    }

    fn capture_output_with_etl(etl: &Path) -> CaptureDenialsOutput {
        CaptureDenialsOutput {
            kind: CaptureDenialsOutput::KIND.to_string(),
            output_path: "denials.json".to_string(),
            exit_code: 0,
            total_denials: 0,
            denied_resources_truncated: false,
            etl_path: Some(etl.to_string_lossy().into_owned()),
        }
    }

    #[test]
    fn cleanup_failure_preserves_successful_capture_output() {
        let output = CaptureDenialsOutput {
            kind: CaptureDenialsOutput::KIND.to_string(),
            output_path: "denials.json".to_string(),
            exit_code: 0,
            total_denials: 1,
            denied_resources_truncated: false,
            etl_path: None,
        };

        let error = combine_capture_output_and_cleanup_results(
            Ok(output.clone()),
            Err(std::io::Error::other("delete failed")),
        )
        .expect_err("cleanup failure should propagate");

        assert_eq!(capture_output_from_cleanup_error(&error), Some(&output));
        assert!(error.to_string().contains("delete failed"));
    }

    #[test]
    fn injected_analyzer_writes_document_and_returns_metadata() {
        let directory = tempfile::tempdir().expect("temp directory");
        let output_path = directory.path().join("denials.json");
        let analyzer = FakeAnalyzer {
            result: Ok(AnalysisResult::complete(vec![DeniedResource {
                resource: r"C:\blocked.txt".to_string(),
                resource_type: ResourceType::File,
                access_type: AccessType::Read,
                pid: 42,
                filetime: 99,
            }])),
        };

        let metadata = BaseContainerSandboxProcess::decode_and_write_denials(
            &analyzer,
            Path::new("ignored.etl"),
            &output_path,
            7,
        )
        .expect("decode succeeds");

        assert_eq!(metadata.kind, CaptureDenialsOutput::KIND);
        assert_eq!(metadata.exit_code, 7);
        assert_eq!(metadata.total_denials, 1);
        let document: DenialsDocument =
            serde_json::from_slice(&std::fs::read(&output_path).unwrap()).unwrap();
        assert_eq!(document.denials.len(), 1);
        let verbose_path =
            crate::learning_mode_core::verbose_logging_sibling_path(&output_path).unwrap();
        let verbose: serde_json::Value =
            serde_json::from_slice(&std::fs::read(verbose_path).unwrap()).unwrap();
        assert_eq!(
            verbose["version"],
            crate::learning_mode_core::capture_diagnostics::CAPTURE_VERBOSE_LOGGING_VERSION
        );
    }

    #[test]
    fn injected_analyzer_writes_empty_document() {
        let directory = tempfile::tempdir().expect("temp directory");
        let output_path = directory.path().join("denials.json");
        let analyzer = FakeAnalyzer {
            result: Ok(AnalysisResult::complete(Vec::new())),
        };

        let metadata = BaseContainerSandboxProcess::decode_and_write_denials(
            &analyzer,
            Path::new("ignored.etl"),
            &output_path,
            0,
        )
        .expect("decode succeeds");

        assert_eq!(metadata.total_denials, 0);
        assert!(output_path.exists());
    }

    #[test]
    fn injected_analyzer_failure_leaves_no_output_file() {
        let directory = tempfile::tempdir().expect("temp directory");
        let etl_path = directory.path().join("capture.etl");
        let output_path = directory.path().join("denials.json");
        std::fs::write(&etl_path, b"fake etl").expect("seed ETL");
        let analyzer = FakeAnalyzer {
            result: Err("simulated decode failure"),
        };

        let error = BaseContainerSandboxProcess::decode_write_and_finalize(
            &analyzer,
            &etl_path,
            None,
            &output_path,
            0,
            false,
        )
        .expect_err("decode should fail");

        assert!(error.to_string().contains("simulated decode failure"));
        assert!(!etl_path.exists());
        assert!(!output_path.exists());
    }

    #[test]
    fn default_etl_cleanup_removes_file_after_success() {
        let directory = tempfile::tempdir().expect("temp directory");
        let etl_path = directory.path().join("capture.etl");
        let output_path = directory.path().join("denials.json");
        std::fs::write(&etl_path, b"fake etl").expect("seed ETL");
        let analyzer = FakeAnalyzer {
            result: Ok(AnalysisResult::complete(Vec::new())),
        };

        let metadata = BaseContainerSandboxProcess::decode_write_and_finalize(
            &analyzer,
            &etl_path,
            None,
            &output_path,
            0,
            false,
        )
        .expect("decode should succeed");

        assert!(metadata.etl_path.is_none());
        assert!(!etl_path.exists());
        assert!(output_path.exists());
    }

    #[test]
    fn default_etl_cleanup_removes_managed_directory() {
        let parent = tempfile::tempdir().expect("temp parent");
        let directory = parent.path().join("managed");
        std::fs::create_dir(&directory).expect("managed directory");
        let etl_path = directory.join("capture.etl");
        let output_path = parent.path().join("denials.json");
        std::fs::write(&etl_path, b"fake etl").expect("seed ETL");
        let analyzer = FakeAnalyzer {
            result: Ok(AnalysisResult::complete(Vec::new())),
        };

        BaseContainerSandboxProcess::decode_write_and_finalize(
            &analyzer,
            &etl_path,
            Some(&directory),
            &output_path,
            0,
            false,
        )
        .expect("decode should succeed");

        assert!(!directory.exists());
        assert!(output_path.exists());
    }

    #[test]
    fn requested_etl_retention_reports_path_and_preserves_file() {
        let directory = tempfile::tempdir().expect("temp directory");
        let etl_path = directory.path().join("capture.etl");
        let output_path = directory.path().join("denials.json");
        std::fs::write(&etl_path, b"fake etl").expect("seed ETL");
        let analyzer = FakeAnalyzer {
            result: Ok(AnalysisResult::complete(Vec::new())),
        };

        let metadata = BaseContainerSandboxProcess::decode_write_and_finalize(
            &analyzer,
            &etl_path,
            None,
            &output_path,
            0,
            true,
        )
        .expect("decode should succeed");

        assert_eq!(
            metadata.etl_path.as_deref(),
            Some(etl_path.to_string_lossy().as_ref())
        );
        assert!(etl_path.exists());
        assert!(output_path.exists());
    }

    #[test]
    fn requested_etl_retention_preserves_file_when_analysis_fails() {
        let directory = tempfile::tempdir().expect("temp directory");
        let etl_path = directory.path().join("capture.etl");
        let output_path = directory.path().join("denials.json");
        std::fs::write(&etl_path, b"fake etl").expect("seed ETL");
        let analyzer = FakeAnalyzer {
            result: Err("simulated decode failure"),
        };

        let error = BaseContainerSandboxProcess::decode_write_and_finalize(
            &analyzer,
            &etl_path,
            None,
            &output_path,
            0,
            true,
        )
        .expect_err("decode should fail");

        let message = error.to_string();
        assert!(message.contains("simulated decode failure"));
        assert!(message.contains("retained ETL file at"));
        assert!(message.contains(&etl_path.to_string_lossy().into_owned()));
        assert!(etl_path.exists());
        assert!(!output_path.exists());
    }

    #[test]
    fn requested_etl_retention_cleans_directory_when_seal_fails() {
        let parent = tempfile::tempdir().expect("temp parent");
        let directory = parent.path().join("managed");
        std::fs::create_dir(&directory).expect("managed directory");
        let etl_path = directory.join("capture.etl");

        let error = finalize_capture_seal_failure::<CaptureDenialsOutput>(
            std::io::Error::other("simulated seal failure"),
            Some(&etl_path),
            Some(&directory),
        )
        .expect_err("seal failure should propagate");

        assert!(error.to_string().contains("simulated seal failure"));
        assert!(!error.to_string().contains("retained ETL file at"));
        assert!(!directory.exists());
    }

    #[test]
    fn abandoned_capture_discards_without_sealing_output() {
        struct DiscardRecordingSession {
            discarded: Arc<std::sync::atomic::AtomicBool>,
        }

        impl CaptureSessionOps for DiscardRecordingSession {
            fn environment(&self) -> HANDLE {
                HANDLE(std::ptr::dangling_mut())
            }

            fn finish(
                self: Box<Self>,
                output_path: Option<&Path>,
            ) -> Result<(), crate::learning_mode_windows::LearningModeError> {
                self.discarded
                    .store(output_path.is_none(), Ordering::SeqCst);
                Ok(())
            }
        }

        let parent = tempfile::tempdir().expect("temp parent");
        let directory = parent.path().join("managed");
        std::fs::create_dir(&directory).expect("managed directory");
        let managed_capture = ManagedCapturePath {
            etl_path: directory.join("capture.etl"),
            directory: directory.clone(),
            armed: true,
        };
        let discarded = Arc::new(std::sync::atomic::AtomicBool::new(false));

        discard_abandoned_capture(
            Box::new(DiscardRecordingSession {
                discarded: Arc::clone(&discarded),
            }),
            Some(managed_capture),
        )
        .expect("discard capture");

        assert!(discarded.load(Ordering::SeqCst));
        assert!(!directory.exists());
    }

    #[test]
    fn successful_process_reports_capture_teardown_failure() {
        let error =
            combine_process_and_teardown_results(Ok(0), Err(std::io::Error::other("seal failed")))
                .expect_err("capture failure must override successful process exit");

        assert!(error.to_string().contains("seal failed"));
    }

    #[test]
    fn wait_and_capture_failures_preserve_retained_etl_path() {
        let error = combine_process_and_teardown_results(
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "script timed out after 1000ms",
            )),
            Err(std::io::Error::other(
                r"decode failed; retained ETL file at C:\Temp\capture.etl",
            )),
        )
        .expect_err("both failures should be reported");

        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        let message = error.to_string();
        assert!(message.contains("script timed out after 1000ms"));
        assert!(message.contains("decode failed"));
        assert!(message.contains(r"C:\Temp\capture.etl"));
    }

    #[test]
    fn is_api_not_implemented_classifies_disabled_feature() {
        assert!(is_api_not_implemented(ERROR_CALL_NOT_IMPLEMENTED.0));
        assert!(is_api_not_implemented(E_NOTIMPL.0 as u32));
        // ERROR_INVALID_PARAMETER and success are not disabled-feature failures.
        assert!(!is_api_not_implemented(87));
        assert!(!is_api_not_implemented(0));
    }

    #[test]
    fn capture_factory_injects_begin_failure() {
        let factory = Arc::new(FakeCaptureFactory {
            trace_sources: LearningModeTraceSources::AccessAndNetwork,
            begin_error: Some((
                "StartLearningModeTrace",
                windows::Win32::Foundation::E_FAIL.0,
            )),
            finish_error: None,
            begin_calls: AtomicUsize::new(0),
            finish_calls: Arc::new(AtomicUsize::new(0)),
        });
        let runner = BaseContainerRunner::with_capture_factory(factory.clone());

        let error = match runner
            .capture_factory
            .begin(&[], PROCESS_SECURITY_ENVIRONMENT_FLAG_NONE)
        {
            Ok(_) => panic!("fake begin must fail"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("StartLearningModeTrace"));
        assert_eq!(factory.begin_calls.load(Ordering::SeqCst), 1);
        assert_eq!(factory.finish_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn capture_factory_injects_finish_failure_once() {
        let factory = Arc::new(FakeCaptureFactory {
            trace_sources: LearningModeTraceSources::AccessAndNetwork,
            begin_error: None,
            finish_error: Some((
                "StopLearningModeTrace",
                windows::Win32::Foundation::E_FAIL.0,
            )),
            begin_calls: AtomicUsize::new(0),
            finish_calls: Arc::new(AtomicUsize::new(0)),
        });
        let runner = BaseContainerRunner::with_capture_factory(factory.clone());
        let session = runner
            .capture_factory
            .begin(&[], PROCESS_SECURITY_ENVIRONMENT_FLAG_NONE)
            .expect("fake begin");

        let error = session.finish(None).expect_err("fake finish must fail");

        assert!(matches!(
            error,
            crate::learning_mode_windows::LearningModeError::HResultCall {
                function: "StopLearningModeTrace",
                ..
            }
        ));
        assert_eq!(factory.begin_calls.load(Ordering::SeqCst), 1);
        assert_eq!(factory.finish_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn validate_runner_rejects_a_sparse_verbatim_environment_before_host_probes() {
        let runner = BaseContainerRunner::new();
        let request = ExecutionRequest {
            env: Some(vec!["SystemRoot=C:\\Windows".to_string()]),
            ..Default::default()
        };

        let error = runner
            .validate(&request)
            .expect_err("BaseContainer must reject the environment before launch");
        assert_eq!(error.failure_phase, FailurePhase::Rejected);
        assert!(error.error_message.contains("LOCALAPPDATA"));
    }

    #[test]
    fn runtime_proxy_builds_psec_environment() {
        let mut request = ExecutionRequest::default();
        request.policy.runtime_network_proxy_specified = true;
        request.policy.network_proxy = ProxyConfig {
            address: Some(ProxyAddress::new("127.0.0.1".to_string(), 8080)),
        };
        request.env = Some(vec!["PATH=C:\\Windows".to_string()]);

        let environment = build_child_env_block(&request)
            .expect("environment")
            .expect("runtime proxy environment");
        let rendered = String::from_utf16_lossy(&environment);
        assert!(rendered.contains("PATH=C:\\Windows"));
        assert!(rendered.contains("HTTP_PROXY=http://127.0.0.1:8080"));
        assert!(rendered.contains("HTTPS_PROXY=http://127.0.0.1:8080"));
    }

    #[test]
    fn absent_env_yields_the_default_user_environment() {
        // No caller environment: the child must get a populated default block,
        // not an empty one.
        let request = ExecutionRequest::default();
        assert!(request.env.is_none());

        let environment = build_child_env_block(&request)
            .expect("environment")
            .expect("PSEC always needs an explicit block");
        let rendered = String::from_utf16_lossy(&environment);
        assert!(
            rendered.len() > 2,
            "default block should carry the user profile variables"
        );
    }

    #[test]
    fn explicitly_empty_env_yields_an_empty_block_not_the_default() {
        // `"env": []` is a request for an empty environment. It must not be
        // silently upgraded to the default profile block.
        let request = ExecutionRequest {
            env: Some(Vec::new()),
            ..Default::default()
        };

        let environment = build_child_env_block(&request)
            .expect("environment")
            .expect("an explicitly empty env must still produce a block");
        assert_eq!(
            environment.len(),
            2,
            "an empty block still requires two terminators"
        );
        assert_eq!(environment, vec![0u16, 0u16]);
    }

    #[test]
    fn supplied_env_is_used_verbatim() {
        // MXC adds nothing to a caller-supplied environment -- notably not the
        // variables Windows requires to be present. A caller that replaces the
        // block owns its contents; a missing requirement surfaces as an
        // actionable launch error instead.
        let request = ExecutionRequest {
            env: Some(vec!["MYVAR=hello".to_string()]),
            ..Default::default()
        };

        let environment = build_child_env_block(&request)
            .expect("environment")
            .expect("explicit block");
        let rendered = String::from_utf16_lossy(&environment);

        assert!(rendered.contains("MYVAR=hello"));
        assert!(!rendered.to_ascii_uppercase().contains("SYSTEMROOT"));
        assert!(!rendered.to_ascii_uppercase().contains("LOCALAPPDATA"));
    }

    #[test]
    fn inherit_default_env_layers_the_caller_entries_on_the_default_block() {
        // `inheritDefaultEnv` is how a caller asks for "the profile block plus
        // these": the defaults must survive, and a caller entry must replace
        // the same-named default rather than being appended alongside it.
        let request = ExecutionRequest {
            env: Some(vec![
                "MYVAR=hello".to_string(),
                "systemroot=C:\\Override".to_string(),
            ]),
            inherit_default_env: true,
            ..Default::default()
        };

        let environment = build_child_env_block(&request)
            .expect("environment")
            .expect("explicit block");
        let rendered = String::from_utf16_lossy(&environment);

        assert!(rendered.contains("MYVAR=hello"));
        assert!(rendered.to_ascii_uppercase().contains("LOCALAPPDATA"));
        assert!(rendered.contains("systemroot=C:\\Override"));
        assert_eq!(
            rendered.to_ascii_uppercase().matches("SYSTEMROOT=").count(),
            1,
            "a caller entry must replace the default, not duplicate it"
        );
    }

    #[test]
    fn supplied_required_environment_values_reach_psec_verbatim() {
        let mut supplied = vec![
            "SYSTEMROOT=C:\\CallerWindows".to_string(),
            "LOCALAPPDATA=C:\\CallerProfile".to_string(),
            "SPACES=one two".to_string(),
            "EQUALS=one=two".to_string(),
            "EMPTY=".to_string(),
        ];
        let request = ExecutionRequest {
            env: Some(supplied.clone()),
            ..Default::default()
        };
        let block = build_child_env_block(&request)
            .expect("environment")
            .expect("explicit PSEC environment");
        let rendered = String::from_utf16(block.as_slice()).expect("valid UTF-16");
        let mut actual = rendered
            .split('\0')
            .filter(|entry| !entry.is_empty())
            .collect::<Vec<_>>();
        actual.sort_unstable();
        supplied.sort_unstable();
        assert_eq!(actual, supplied);
    }

    #[test]
    fn build_process_security_environment_spec_produces_valid_psec() {
        let mut request = ExecutionRequest::default();
        request.policy.capabilities = vec!["internetClient".into(), "registryRead".into()];
        request.policy.readwrite_paths = vec!["C:\\temp".into()];
        request.policy.readonly_paths = vec!["C:\\Windows".into()];
        request.policy.denied_paths = vec!["C:\\secret".into()];

        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);

        assert!(psec_layout::process_security_environment_buffer_has_identifier(&bytes));
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
        let version = spec.version();
        assert_eq!(version.major(), 1);
        assert_eq!(version.minor(), 0);
        assert_eq!(spec.capabilities(), Some("internetClient,registryRead"));
        assert!(spec.disallow_win32k_system_calls());
        assert_eq!(
            spec.ui_restrictions(),
            expected_mask(EffectiveUiRestrictions {
                block_clipboard_read: true,
                block_clipboard_write: true,
                block_input_injection: true,
                block_input_method_changes: true,
                block_external_ui_objects: true,
                block_global_ui_namespace: true,
                block_desktop_switching: true,
                block_logoff_or_shutdown: true,
                block_system_parameter_changes: true,
                block_display_settings_changes: true,
            })
        );
        assert_eq!(
            spec.fs_read_write().unwrap().iter().collect::<Vec<_>>(),
            vec!["C:\\temp"]
        );
        assert_eq!(
            spec.fs_read_only().unwrap().iter().collect::<Vec<_>>(),
            vec!["C:\\Windows"]
        );
        assert_eq!(
            spec.fs_deny().unwrap().iter().collect::<Vec<_>>(),
            vec!["C:\\secret"]
        );
        let egress = spec
            .network_policy()
            .and_then(|policy| policy.egress())
            .expect("PSEC must carry an explicit egress default");
        assert_eq!(egress.default_action(), psec_layout::FilterAction::deny);
        assert!(egress.allow().is_none());
        assert!(egress.deny().is_none());
    }

    #[test]
    fn permissive_ui_policy_serializes_no_tier1_ui_restrictions() {
        let mut request = ExecutionRequest::default();
        request.policy.ui = UiPolicy {
            disable: false,
            clipboard: ClipboardPolicy::All,
            injection: true,
        };
        request.policy.base_process_ui = BaseProcessUiConfig {
            isolation: "desktop".to_string(),
            desktop_system_control: true,
            system_settings: "all".to_string(),
            ime: true,
        };

        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();

        assert!(!spec.disallow_win32k_system_calls());
        assert_eq!(spec.ui_restrictions(), 0);
    }

    #[test]
    fn every_ui_knob_is_serialized_into_the_psec_spec() {
        type Change = fn(&mut ExecutionRequest);
        let cases: &[(&str, Change, u64)] = &[
            (
                "clipboard",
                |r| r.policy.ui.clipboard = ClipboardPolicy::Write,
                0x2,
            ),
            ("injection", |r| r.policy.ui.injection = false, 0x200),
            (
                "isolation",
                |r| r.policy.base_process_ui.isolation = "handles".into(),
                0x1,
            ),
            (
                "systemSettings",
                |r| r.policy.base_process_ui.system_settings = "parameters".into(),
                0x10,
            ),
            (
                "desktopSystemControl",
                |r| r.policy.base_process_ui.desktop_system_control = false,
                0xc0,
            ),
            ("ime", |r| r.policy.base_process_ui.ime = false, 0x100),
            ("disable", |r| r.policy.ui.disable = true, 0x2ff),
        ];
        for (name, change, mask) in cases {
            let mut request = ExecutionRequest::default();
            request.policy.ui = UiPolicy {
                disable: false,
                clipboard: ClipboardPolicy::All,
                injection: true,
            };
            request.policy.base_process_ui = BaseProcessUiConfig {
                isolation: "desktop".into(),
                desktop_system_control: true,
                system_settings: "all".into(),
                ime: true,
            };
            change(&mut request);
            let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
            let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
            assert_eq!(spec.ui_restrictions(), *mask, "{name}");
            assert_eq!(
                spec.disallow_win32k_system_calls(),
                request.policy.ui.disable,
                "{name}"
            );
        }
    }

    #[test]
    fn build_process_security_environment_spec_serializes_enumerate_paths_as_v1_1() {
        let mut request = ExecutionRequest::default();
        request.policy.enumerate_paths = vec!["C:\\tools".into()];

        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();

        assert_eq!(spec.version().major(), 1);
        assert_eq!(spec.version().minor(), 1);
        assert_eq!(
            spec.fs_enumerate().unwrap().iter().collect::<Vec<_>>(),
            vec!["C:\\tools"]
        );
    }

    #[test]
    fn capture_denials_directional_default_deny_reaches_tessera_network_policy() {
        let mut request = ExecutionRequest::default();
        request.policy.capture_denials = Some(Default::default());
        request.policy.network_egress = Some(NetworkEgressPolicy {
            default: NetworkAction::Deny,
            ..Default::default()
        });

        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
        let egress = spec
            .network_policy()
            .and_then(|policy| policy.egress())
            .expect("PSEC must carry the Tessera egress policy");

        assert_eq!(spec.capabilities(), Some("internetClient"));
        assert_eq!(egress.default_action(), psec_layout::FilterAction::deny);
    }

    #[test]
    fn capture_capability_requires_a_network_aware_trace() {
        let mut request = ExecutionRequest::default();
        request.policy.capture_denials = Some(Default::default());
        request.policy.network_egress = Some(NetworkEgressPolicy {
            default: NetworkAction::Deny,
            ..Default::default()
        });

        for (trace_sources, capture_enabled, expected_capabilities) in [
            (LearningModeTraceSources::AccessOnly, true, None),
            (
                LearningModeTraceSources::AccessAndNetwork,
                true,
                Some("internetClient"),
            ),
            (LearningModeTraceSources::AccessOnly, false, None),
            (LearningModeTraceSources::AccessAndNetwork, false, None),
        ] {
            request.policy.capture_denials = capture_enabled.then(Default::default);
            let factory = Arc::new(FakeCaptureFactory {
                trace_sources,
                begin_error: None,
                finish_error: None,
                begin_calls: AtomicUsize::new(0),
                finish_calls: Arc::new(AtomicUsize::new(0)),
            });
            let runner = BaseContainerRunner::with_capture_factory(factory);
            let (bytes, capture_network_decisions) = runner
                .build_capture_aware_security_environment_spec(
                    &request,
                    SecurityEnvironmentVersion::V1_0,
                )
                .unwrap();
            let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();

            assert_eq!(spec.capabilities(), expected_capabilities);
            assert_eq!(
                capture_network_decisions,
                capture_enabled && trace_sources.includes_network()
            );
            let egress = spec.network_policy().unwrap().egress().unwrap();
            assert_eq!(egress.default_action(), psec_layout::FilterAction::deny);
            assert!(egress.allow().is_none());
            assert!(egress.deny().is_none());
        }
    }

    #[test]
    fn capture_capability_requires_an_explicit_direct_egress_section() {
        for (network, expected_capabilities) in [
            (None, None),
            (
                Some(wire::Network {
                    egress: None,
                    ingress: Some(wire::NetworkIngress {
                        default: Some(wire::NetworkAction::Deny),
                        host_loopback: Some(wire::NetworkAction::Deny),
                    }),
                }),
                None,
            ),
            (
                Some(wire::Network {
                    egress: Some(wire::NetworkEgress {
                        default: Some(wire::NetworkAction::Deny),
                        allow: None,
                        deny: None,
                    }),
                    ingress: None,
                }),
                Some("internetClient"),
            ),
        ] {
            let mut request = ExecutionRequest::default();
            request.policy.capture_denials = Some(Default::default());
            parse_network_policy(
                &mut request.policy,
                NetworkSections {
                    network,
                    runtime: None,
                    process_container: None,
                },
                &ContainmentBackend::ProcessContainer,
            )
            .unwrap();

            let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
            let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
            let egress = spec
                .network_policy()
                .and_then(|policy| policy.egress())
                .expect("PSEC must retain deny-default egress");

            assert_eq!(spec.capabilities(), expected_capabilities);
            assert_eq!(egress.default_action(), psec_layout::FilterAction::deny);
        }
    }

    #[test]
    fn directional_default_deny_without_capture_does_not_add_internet_capability() {
        let mut request = ExecutionRequest::default();
        request.policy.network_egress = Some(NetworkEgressPolicy {
            default: NetworkAction::Deny,
            ..Default::default()
        });

        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
        let egress = spec
            .network_policy()
            .and_then(|policy| policy.egress())
            .expect("PSEC must retain deny-default egress");

        assert!(spec.capabilities().is_none());
        assert_eq!(egress.default_action(), psec_layout::FilterAction::deny);
    }

    #[test]
    fn capture_denials_proxy_preserves_proxy_capability_posture() {
        let mut request = ExecutionRequest::default();
        request.policy.capture_denials = Some(Default::default());
        request.policy.runtime_network_proxy_specified = true;
        request.policy.network_proxy = ProxyConfig {
            address: Some(ProxyAddress::new("127.0.0.1".to_string(), 8080)),
        };
        request.policy.network_egress = Some(NetworkEgressPolicy {
            default: NetworkAction::Deny,
            ..Default::default()
        });
        request.policy.network_ingress = Some(NetworkIngressPolicy {
            default: NetworkAction::Allow,
            host_loopback: NetworkAction::Allow,
        });

        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();

        assert_eq!(
            spec.capabilities(),
            Some("privateNetworkClientServer,networkLoopback")
        );
        assert!(spec
            .capabilities()
            .is_none_or(|capabilities| !capabilities.contains("internetClient")));
        assert!(spec
            .network_policy()
            .and_then(|network| network.proxy())
            .is_some());
    }

    #[test]
    fn build_process_security_environment_spec_ignores_empty_capability() {
        let mut request = ExecutionRequest::default();
        request.policy.capabilities = vec![String::new()];
        request.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
            default: NetworkAction::Allow,
            ..Default::default()
        });

        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();

        assert_eq!(spec.capabilities(), Some("internetClient"));
    }

    #[test]
    fn build_process_security_environment_spec_preserves_implicit_deny_egress() {
        let request = ExecutionRequest::default();

        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
        let egress = spec
            .network_policy()
            .and_then(|policy| policy.egress())
            .expect("PSEC must carry an explicit egress default");

        assert_eq!(egress.default_action(), psec_layout::FilterAction::deny);
        assert!(spec.capabilities().is_none());
    }

    #[test]
    fn build_process_security_environment_spec_preserves_directional_allow_egress() {
        let mut request = ExecutionRequest::default();
        request.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
            default: NetworkAction::Allow,
            ..Default::default()
        });

        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
        let egress = spec
            .network_policy()
            .and_then(|policy| policy.egress())
            .expect("PSEC must carry an explicit egress default");

        assert_eq!(egress.default_action(), psec_layout::FilterAction::allow);
        assert_eq!(spec.capabilities(), Some("internetClient"));
    }

    #[test]
    fn psec_direct_host_loopback_encodes_capability_and_peer() {
        let mut request = host_loopback_request();
        request.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
            default: NetworkAction::Allow,
            ..Default::default()
        });

        for version in [
            SecurityEnvironmentVersion::V1_0,
            SecurityEnvironmentVersion::V1_1,
        ] {
            for (default, capabilities) in [
                (
                    NetworkAction::Allow,
                    "internetClient,privateNetworkClientServer,networkLoopback",
                ),
                (NetworkAction::Deny, "internetClient,networkLoopback"),
            ] {
                request.policy.network_ingress.as_mut().unwrap().default = default;
                request.policy.enumerate_paths = if version == SecurityEnvironmentVersion::V1_1 {
                    vec!["C:\\tools".to_string()]
                } else {
                    Vec::new()
                };
                let bytes = build_psec_v1_security_environment_spec(&request, version, false);
                let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
                let network = spec.network_policy().unwrap();

                assert_eq!(spec.version().minor(), version.minor);
                assert_eq!(spec.capabilities(), Some(capabilities));
                assert_eq!(
                network.allowed_appcontainer_peer(),
                Some(
                    crate::process_container_common::base_container_helpers::LOOPBACK_NETWORK_PEER
                )
            );
                assert_eq!(spec.fs_enumerate().is_some(), version.minor == 1);
                assert!(network.ingress().is_none());
                assert!(network.proxy().is_none());
                assert_eq!(
                    network.egress().unwrap().default_action(),
                    psec_layout::FilterAction::allow
                );
            }
        }
    }

    #[test]
    fn psec_direct_host_loopback_default_and_explicit_deny_do_not_grant_loopback() {
        for ingress in [
            None,
            Some(crate::mxc_common::models::NetworkIngressPolicy {
                default: NetworkAction::Allow,
                host_loopback: NetworkAction::Deny,
            }),
        ] {
            let mut request = ExecutionRequest::default();
            request.policy.network_ingress = ingress;
            for version in [
                SecurityEnvironmentVersion::V1_0,
                SecurityEnvironmentVersion::V1_1,
            ] {
                let bytes = build_psec_v1_security_environment_spec(&request, version, false);
                let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();

                assert!(!spec
                    .capabilities()
                    .unwrap_or_default()
                    .split(',')
                    .any(|capability| capability == "networkLoopback"));
                assert!(spec
                    .network_policy()
                    .unwrap()
                    .allowed_appcontainer_peer()
                    .is_none());
            }
        }
    }

    #[test]
    fn required_psec_contract_uses_v1_1_for_enumeration() {
        for mut request in [host_loopback_request(), identityless_proxy_request()] {
            request.policy.enumerate_paths = enumerate_request().policy.enumerate_paths;
            assert_eq!(
                BaseContainerRunner::choose_min_required_psec_version_for_request(&request),
                SecurityEnvironmentVersion::V1_1
            );
        }
    }

    #[test]
    fn loopback_and_proxy_do_not_raise_minimum_psec_version() {
        let _guard =
            crate::process_container_common::test_env::CaptureCapabilityGuard::set(true, false);
        for request in [host_loopback_request(), identityless_proxy_request()] {
            assert!(
                BaseContainerRunner::can_backend_service_request(&request).can_service_request()
            );
            assert_eq!(
                BaseContainerRunner::choose_min_required_psec_version_for_request(&request),
                SecurityEnvironmentVersion::V1_0
            );
        }
    }

    #[test]
    fn required_psec_contract_defaults_to_v1_0() {
        assert_eq!(
            BaseContainerRunner::choose_min_required_psec_version_for_request(
                &ExecutionRequest::default(),
            ),
            SecurityEnvironmentVersion::V1_0
        );
    }

    fn identityless_proxy_request() -> ExecutionRequest {
        let mut request = host_loopback_request();
        request.policy.runtime_network_proxy_specified = true;
        request.policy.network_proxy = ProxyConfig {
            address: Some(ProxyAddress::new("127.0.0.1".to_string(), 8080)),
        };
        request
    }

    #[test]
    fn identityless_loopback_proxy_requires_base_container_api() {
        let _guard =
            crate::process_container_common::test_env::CaptureCapabilityGuard::set(false, false);
        assert!(!BaseContainerRunner::supports_identityless_loopback_proxy().unwrap());
    }

    #[test]
    #[should_panic(
        expected = "build_psec_v1_security_environment_spec only supports PSEC major version 1"
    )]
    fn psec_v1_builder_rejects_other_major_versions() {
        build_psec_v1_security_environment_spec(
            &ExecutionRequest::default(),
            SecurityEnvironmentVersion { major: 2, minor: 0 },
            false,
        );
    }

    #[test]
    fn psec_enumeration_omits_ingress_table() {
        let request = enumerate_request();
        let bytes = build_psec_v1_security_environment_spec(
            &request,
            SecurityEnvironmentVersion::V1_1,
            false,
        );
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();

        assert_eq!(spec.version().minor(), 1);
        assert!(spec.network_policy().unwrap().ingress().is_none());
    }

    #[test]
    fn psec_ingress_default_allow_uses_private_network_capability() {
        let mut request = ExecutionRequest::default();
        request.policy.network_ingress = Some(crate::mxc_common::models::NetworkIngressPolicy {
            default: NetworkAction::Allow,
            host_loopback: NetworkAction::Deny,
        });
        request.policy.allowed_proxy_peer = Some("S-1-15-2-1".into());

        for version in [
            SecurityEnvironmentVersion::V1_0,
            SecurityEnvironmentVersion::V1_1,
        ] {
            let bytes = build_psec_v1_security_environment_spec(&request, version, false);
            let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
            let network = spec.network_policy().expect("network policy");

            assert_eq!(spec.version().minor(), version.minor);
            assert_eq!(
                spec.capabilities(),
                Some(
                    crate::process_container_common::network_policy_helpers::PRIVATE_NETWORK_CAPABILITY
                )
            );
            assert_eq!(network.allowed_appcontainer_peer(), Some("S-1-15-2-1"));
            assert!(network.ingress().is_none());
        }
    }

    #[test]
    fn psec_proxy_and_direct_egress_forms_are_mutually_exclusive() {
        for runtime_proxy_specified in [false, true] {
            let mut request = ExecutionRequest::default();
            request.policy.runtime_network_proxy_specified = runtime_proxy_specified;
            request.policy.network_proxy = ProxyConfig {
                address: Some(ProxyAddress::new("127.0.0.1".to_string(), 8080)),
            };
            request.policy.allowed_proxy_peer = Some("Contoso.Proxy_12345".to_string());

            let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
            let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
            let network = spec.network_policy().expect("network policy");
            assert_eq!(
                network.proxy().and_then(|proxy| proxy.url()),
                Some("http://127.0.0.1:8080")
            );
            assert_eq!(
                network.allowed_appcontainer_peer(),
                Some("Contoso.Proxy_12345")
            );
            assert!(network.egress().is_none());
        }

        let request = ExecutionRequest::default();
        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
        let network = spec.network_policy().expect("network policy");
        assert!(network.proxy().is_none());
        assert!(network.egress().is_some());
    }

    fn request_with_rich_network_rules() -> ExecutionRequest {
        let mut request = ExecutionRequest::default();
        request.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
            default: NetworkAction::Deny,
            allow: vec![NetworkRule {
                to: vec![
                    NetworkPeer {
                        cidr: NetworkCidr {
                            address: "10.0.0.0".parse().unwrap(),
                            prefix_length: 8,
                        },
                        except: vec![NetworkCidr {
                            address: "10.1.0.0".parse().unwrap(),
                            prefix_length: 16,
                        }],
                    },
                    NetworkPeer {
                        cidr: NetworkCidr {
                            address: "2001:db8::".parse().unwrap(),
                            prefix_length: 32,
                        },
                        except: Vec::new(),
                    },
                ],
                ports: vec![NetworkPort {
                    protocol: NetworkProtocol::Icmp,
                    port: None,
                    end_port: None,
                }],
            }],
            deny: vec![NetworkRule {
                to: Vec::new(),
                ports: vec![NetworkPort {
                    protocol: NetworkProtocol::Tcp,
                    port: Some(8000),
                    end_port: Some(8080),
                }],
            }],
        });
        request
    }

    #[test]
    fn build_process_security_environment_spec_preserves_rich_network_rules() {
        let request = request_with_rich_network_rules();
        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
        let egress = spec
            .network_policy()
            .and_then(|policy| policy.egress())
            .expect("egress policy");

        assert_eq!(spec.capabilities(), Some("internetClient"));
        let allow = egress.allow().expect("allow rules");
        assert_eq!(allow.len(), 2, "ICMP must expand by address family");
        assert_eq!(
            allow.get(0).ports().unwrap().get(0).protocol(),
            psec_layout::IpProtocol::icmpv4
        );
        let ipv4_destination = allow.get(0).destinations().unwrap().get(0);
        assert_eq!(
            ipv4_destination.subnet().unwrap().address(),
            Some("10.0.0.0")
        );
        assert_eq!(
            ipv4_destination.except().unwrap().get(0).address(),
            Some("10.1.0.0")
        );
        assert_eq!(
            allow.get(1).ports().unwrap().get(0).protocol(),
            psec_layout::IpProtocol::icmpv6
        );
        assert_eq!(
            allow
                .get(1)
                .destinations()
                .unwrap()
                .get(0)
                .subnet()
                .unwrap()
                .address(),
            Some("2001:db8::")
        );

        let denied_port = egress.deny().unwrap().get(0).ports().unwrap().get(0);
        assert_eq!(denied_port.protocol(), psec_layout::IpProtocol::tcp);
        assert_eq!(denied_port.port(), 8000);
        assert_eq!(denied_port.end_port(), 8080);
    }

    #[test]
    fn build_process_security_environment_spec_splits_mixed_icmp_rules() {
        let mut request = ExecutionRequest::default();
        request.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
            default: NetworkAction::Deny,
            allow: vec![NetworkRule {
                to: Vec::new(),
                ports: vec![
                    NetworkPort {
                        protocol: NetworkProtocol::Tcp,
                        port: Some(443),
                        end_port: None,
                    },
                    NetworkPort {
                        protocol: NetworkProtocol::Icmp,
                        port: None,
                        end_port: None,
                    },
                ],
            }],
            deny: Vec::new(),
        });

        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
        let allow = spec
            .network_policy()
            .and_then(|policy| policy.egress())
            .and_then(|egress| egress.allow())
            .expect("allow rules");

        assert_eq!(allow.len(), 3);
        assert_eq!(
            allow.get(0).ports().unwrap().get(0).protocol(),
            psec_layout::IpProtocol::tcp
        );
        assert_eq!(
            allow.get(1).ports().unwrap().get(0).protocol(),
            psec_layout::IpProtocol::icmpv4
        );
        assert_eq!(
            allow.get(2).ports().unwrap().get(0).protocol(),
            psec_layout::IpProtocol::icmpv6
        );
    }

    #[test]
    fn build_process_security_environment_spec_limits_icmp_to_destination_family() {
        for (cidr, expected_protocol) in [
            ("10.0.0.0/8", psec_layout::IpProtocol::icmpv4),
            ("2001:db8::/32", psec_layout::IpProtocol::icmpv6),
        ] {
            let (address, prefix_length) = cidr.split_once('/').unwrap();
            let mut request = ExecutionRequest::default();
            request.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
                default: NetworkAction::Deny,
                allow: vec![NetworkRule {
                    to: vec![NetworkPeer {
                        cidr: NetworkCidr {
                            address: address.parse().unwrap(),
                            prefix_length: prefix_length.parse().unwrap(),
                        },
                        except: Vec::new(),
                    }],
                    ports: vec![NetworkPort {
                        protocol: NetworkProtocol::Icmp,
                        port: None,
                        end_port: None,
                    }],
                }],
                deny: Vec::new(),
            });

            let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
            let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
            let allow = spec
                .network_policy()
                .and_then(|policy| policy.egress())
                .and_then(|egress| egress.allow())
                .expect("allow rules");

            assert_eq!(allow.len(), 1, "{cidr} must emit one ICMP family");
            assert_eq!(
                allow.get(0).ports().unwrap().get(0).protocol(),
                expected_protocol
            );
        }
    }

    #[test]
    fn build_process_security_environment_spec_preserves_all_port_destinations() {
        let peer = NetworkPeer {
            cidr: NetworkCidr {
                address: "10.0.0.0".parse().unwrap(),
                prefix_length: 8,
            },
            except: Vec::new(),
        };
        let mut request = ExecutionRequest::default();
        request.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
            default: NetworkAction::Deny,
            allow: vec![NetworkRule {
                to: vec![peer.clone()],
                ports: Vec::new(),
            }],
            deny: vec![NetworkRule {
                to: vec![peer],
                ports: Vec::new(),
            }],
        });

        let bytes = BaseContainerRunner::build_process_security_environment_spec(&request);
        let spec = psec_layout::root_as_process_security_environment(&bytes).unwrap();
        let egress = spec
            .network_policy()
            .and_then(|policy| policy.egress())
            .expect("egress policy");

        for rule in [
            egress.allow().unwrap().get(0),
            egress.deny().unwrap().get(0),
        ] {
            assert!(rule.ports().is_none(), "empty ports means all ports");
            assert_eq!(
                rule.destinations()
                    .unwrap()
                    .get(0)
                    .subnet()
                    .unwrap()
                    .address(),
                Some("10.0.0.0")
            );
        }
    }

    #[test]
    fn conflicting_proxy_identity_table() {
        for allowed_proxy_peer in [false, true] {
            for host_loopback in [NetworkAction::Deny, NetworkAction::Allow] {
                let mut policy = ContainerPolicy {
                    network_ingress: Some(crate::mxc_common::models::NetworkIngressPolicy {
                        default: NetworkAction::Allow,
                        host_loopback,
                    }),
                    ..Default::default()
                };
                if allowed_proxy_peer {
                    policy.allowed_proxy_peer = Some("Contoso.Proxy_123".to_string());
                }

                assert_eq!(
                    has_conflicting_proxy_identity(&policy),
                    allowed_proxy_peer && host_loopback == NetworkAction::Allow
                );
            }
        }
    }

    #[test]
    fn validate_rejects_conflicting_proxy_identity_paths() {
        let runner = BaseContainerRunner::with_capture_factory(fake_capture_factory());
        let mut request = ExecutionRequest {
            dry_run: true,
            ..Default::default()
        };
        request.policy.allowed_proxy_peer = Some("Contoso.Proxy_123".to_string());
        request.policy.network_ingress = Some(crate::mxc_common::models::NetworkIngressPolicy {
            default: NetworkAction::Allow,
            host_loopback: NetworkAction::Allow,
        });

        let error = runner
            .validate(&request)
            .expect_err("proxy peer identity and host loopback are mutually exclusive");
        assert_eq!(
            error.error_message,
            "processContainer.network.allowedProxyPeer grants loopback access only to the \
             specified peer and cannot be combined with \
             network.ingress.hostLoopback='allow', which grants unrestricted host-loopback access"
        );
    }

    #[test]
    fn legacy_proxy_is_not_psec_compatible() {
        let mut request = ExecutionRequest::default();
        request.policy.network_proxy = ProxyConfig {
            address: Some(ProxyAddress::new("127.0.0.1".to_string(), 8080)),
        };

        assert!(
            !BaseContainerRunner::can_backend_service_request(&request).can_service_request(),
            "legacy proxy requests must be rejected by native ProcessContainer"
        );
    }

    #[test]
    fn capture_runtime_proxy_uses_native_contract() {
        let _guard =
            crate::process_container_common::test_env::CaptureCapabilityGuard::set(true, true);
        let mut request = ExecutionRequest::default();
        request.policy.capture_denials = Some(Default::default());
        request.policy.runtime_network_proxy_specified = true;
        request.policy.network_proxy = ProxyConfig {
            address: Some(ProxyAddress::new("127.0.0.1".to_string(), 8080)),
        };
        assert!(BaseContainerRunner::can_backend_service_request(&request).can_service_request());
    }

    // ---- validate_runner: unsupported policy fields surface as errors. ----

    use crate::mxc_common::sandbox_process::SandboxBackend;

    #[test]
    fn relative_filesystem_paths_are_rejected_even_for_dry_run() {
        let runner = BaseContainerRunner::with_capture_factory(fake_capture_factory());
        for dry_run in [false, true] {
            for field in [
                "filesystem.readwritePaths",
                "filesystem.readonlyPaths",
                "filesystem.deniedPaths",
                "processContainer.filesystem.enumeratePaths",
            ] {
                for path in [
                    "secret.txt",
                    r".\secret.txt",
                    r"..\secret.txt",
                    r"C:secret.txt",
                    "C:",
                    r"\secret.txt",
                    "/secret.txt",
                    r"\\server",
                ] {
                    let mut request = ExecutionRequest {
                        dry_run,
                        ..Default::default()
                    };
                    request.policy.readwrite_paths = vec![r"C:\workspace".into()];
                    let paths = match field {
                        "filesystem.readwritePaths" => &mut request.policy.readwrite_paths,
                        "filesystem.readonlyPaths" => &mut request.policy.readonly_paths,
                        "filesystem.deniedPaths" => &mut request.policy.denied_paths,
                        _ => &mut request.policy.enumerate_paths,
                    };
                    paths.push(path.into());
                    let error = runner.validate(&request).expect_err(&format!(
                        "{field}={path:?} must fail before native policy creation"
                    ));
                    assert_eq!(error.failure_phase, FailurePhase::Rejected);
                    assert!(
                        error
                            .error_message
                            .contains(&format!("{field} contains an invalid path \"{path}\""))
                            && error.error_message.contains("fully qualified"),
                        "{}",
                        error.error_message
                    );
                }
            }
        }
    }

    #[test]
    fn relative_filesystem_paths_are_rejected_by_runner_and_probe() {
        let _guard =
            crate::process_container_common::test_env::PolicyCapabilityGuard::set(true, true, true);
        let mut request = ExecutionRequest::default();
        request.policy.readwrite_paths = vec![r"C:\workspace".into()];
        request.policy.denied_paths = vec!["secret.txt".into()];

        assert!(!BaseContainerRunner::can_backend_service_request(&request).can_service_request());
        let error = BaseContainerRunner::for_request(&request)
            .err()
            .expect("relative deny must prevent runner construction");
        assert_eq!(error.code, MxcErrorCode::PolicyValidation);
        assert!(error
            .message
            .contains("filesystem.deniedPaths contains an invalid path \"secret.txt\""));
        let probe = crate::process_container_common::probe::run_probe(&request);
        assert_eq!(probe.tier, None);
        assert_eq!(probe.error.as_deref(), Some(error.message.as_str()));
        assert!(probe.probes.base_container_api_present);
        assert!(probe.probes.base_container_supports_deny_paths);
    }

    #[test]
    fn relative_filesystem_path_diagnostic_escapes_control_and_format_characters() {
        let runner = BaseContainerRunner::with_capture_factory(fake_capture_factory());
        let mut request = ExecutionRequest::default();
        request.policy.denied_paths = vec!["secret\n\u{202e}.txt".into()];
        let error = runner.validate(&request).expect_err("relative path");
        assert!(
            error.error_message.contains(
                r#"filesystem.deniedPaths contains an invalid path "secret\n\u{202e}.txt""#
            ),
            "{}",
            error.error_message
        );
        assert!(!error.error_message.contains(['\n', '\u{202e}']));
    }

    #[test]
    fn fully_qualified_filesystem_paths_remain_valid() {
        let runner = BaseContainerRunner::with_capture_factory(fake_capture_factory());
        let mut request = ExecutionRequest {
            dry_run: true,
            ..Default::default()
        };
        let paths = vec![
            r"C:\workspace".into(),
            r"C:\workspace\missing.txt".into(),
            r"\\server\share\workspace".into(),
            r"\\?\C:\workspace".into(),
            r"\\?\UNC\server\share\workspace".into(),
        ];
        request.policy.readwrite_paths = paths.clone();
        request.policy.readonly_paths = paths.clone();
        request.policy.denied_paths = paths.clone();
        request.policy.enumerate_paths = paths;
        assert!(runner.validate(&request).is_ok());
    }

    #[test]
    fn validate_runner_accepts_empty_policy() {
        let _guard = crate::process_container_common::test_env::lock();
        let runner = BaseContainerRunner::new();
        let request = ExecutionRequest::default();
        // validate_runner may still surface the host-API-unavailable error on
        // dev machines where BaseContainer isn't present; we only assert that
        // the policy-field checks above don't fire. Skip when the host doesn't
        // expose the API.
        if BaseContainerRunner::is_base_container_api_present() {
            runner
                .validate(&request)
                .expect("an empty policy must validate when the host API is available");
        }
    }

    #[test]
    fn lpac_is_rejected_before_constructing_a_runner() {
        let _guard =
            crate::process_container_common::test_env::CaptureCapabilityGuard::set(true, true);
        let mut request = ExecutionRequest::default();
        request.policy.least_privilege_mode = true;
        let error = BaseContainerRunner::for_request(&request)
            .err()
            .expect("LPAC must be rejected");
        assert_eq!(error.code, MxcErrorCode::BackendUnavailable);
        assert_eq!(
            error.message,
            "Windows ProcessContainer cannot enforce the requested LPAC or legacy network.proxy policy"
        );
    }

    #[test]
    fn unsupported_host_capabilities_are_rejected_by_runner_and_probe() {
        use crate::process_container_common::probe::run_probe;
        use crate::process_container_common::test_env::PolicyCapabilityGuard;
        use BaseContainerRequestDecision::{
            DeniedPathsUnsupported, EnumeratePathsUnsupported, NativeCaptureUnavailable,
        };

        for (decision, message, code) in [
            (
                DeniedPathsUnsupported,
                "Windows ProcessContainer requires native PSEC denied-path support for this request",
                MxcErrorCode::BackendUnavailable,
            ),
            (
                EnumeratePathsUnsupported,
                "Windows ProcessContainer requires native PSEC enumeration-only access support for this request",
                MxcErrorCode::BackendUnavailable,
            ),
            (
                NativeCaptureUnavailable,
                "Windows ProcessContainer requires native Learning Mode capture support for this request",
                MxcErrorCode::BackendUnavailable,
            ),
        ] {
            let _guard = PolicyCapabilityGuard::set(
                decision != DeniedPathsUnsupported,
                decision != EnumeratePathsUnsupported,
                decision != NativeCaptureUnavailable,
            );
            let mut request = ExecutionRequest::default();
            match decision {
                DeniedPathsUnsupported => request.policy.denied_paths.push(r"C:\denied".into()),
                EnumeratePathsUnsupported => {
                    request.policy.enumerate_paths.push(r"C:\enumerate".into())
                }
                NativeCaptureUnavailable => {
                    request.policy.capture_denials = Some(Default::default())
                }
                _ => unreachable!("only unsupported capability decisions are exercised"),
            }
            assert_eq!(
                BaseContainerRunner::can_backend_service_request(&request),
                decision
            );
            let error = BaseContainerRunner::for_request(&request)
                .err()
                .expect("an unsupported capability must be rejected");
            assert_eq!((error.code, error.message.as_str()), (code, message));
            let probe = run_probe(&request);
            assert_eq!(probe.tier, None);
            assert_eq!(probe.needs_dacl_augmentation, None);
            assert_eq!(probe.error.as_deref(), Some(message));
        }
    }
}
