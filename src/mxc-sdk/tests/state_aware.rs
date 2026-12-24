// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host-independent tests for typed and raw lifecycle APIs and internal binding adapters.
//!
//! These exercise request parsing, phase routing, and error mapping without a
//! live host backend. The lifecycle backends — IsolationSession, WSLc
//! and Windows MxcProcess — are Windows-only, and IsolationSession additionally
//! needs the OS-side IsoSessionOps service, so the real lifecycle paths are
//! exercised by the executor E2E suites instead.
//!
//! Those suites drive the `ExecStdio::Relayed` path. The
//! `ExecStdio::Piped` path [`execute_lifecycle_json`] uses is covered end-to-end by
//! `tests/isolation_session.rs`, which is gated on a host running the OS-side
//! service. So the assertions here deliberately stop at the facade's contract:
//! parse, reject one-shot, reject non-dry-run exec, surface unsupported_phase
//! for a backend without a lifecycle implementation, and honour the Windows MxcProcess
//! experimental opt-in — which stays host-independent because the gate runs
//! before backend dispatch.

use mxc_sdk::__ffi::{execute_lifecycle_json, run_lifecycle_json};
use mxc_sdk::v1::{
    container, dev, ContainerId, DeprovisionOptions, ExecutionRequest, ExecutionResult,
    LifecycleResult, MxcProcess, MxcPtyProcess, ProvisionOptions, ProvisionRequest,
    ProvisionResult, RunInContainerOptions, SpawnInContainerOptions, StartOptions, StopOptions,
    ValidationResult,
};
use mxc_sdk::v1::{Error, ErrorCode};

#[test]
fn typed_lifecycle_api_is_operation_specific() {
    let _: fn(ProvisionRequest, ProvisionOptions) -> Result<ProvisionResult, Error> =
        container::provision_container;
    let _: fn(ProvisionRequest, ProvisionOptions) -> Result<ValidationResult, Error> =
        container::validate_provision;
    let _: fn(&ContainerId, StartOptions) -> Result<LifecycleResult, Error> =
        container::start_container;
    let _: fn(&ContainerId, StartOptions) -> Result<ValidationResult, Error> =
        container::validate_start;
    let _: fn(&ContainerId, StopOptions) -> Result<LifecycleResult, Error> =
        container::stop_container;
    let _: fn(&ContainerId, StopOptions) -> Result<ValidationResult, Error> =
        container::validate_stop;
    let _: fn(&ContainerId, DeprovisionOptions) -> Result<LifecycleResult, Error> =
        container::deprovision_container;
    let _: fn(&ContainerId, DeprovisionOptions) -> Result<ValidationResult, Error> =
        container::validate_deprovision;
    let _: fn(
        &ContainerId,
        ExecutionRequest,
        SpawnInContainerOptions,
    ) -> Result<MxcProcess, Error> = container::spawn_in_container;
    let _: fn(
        &ContainerId,
        ExecutionRequest,
        RunInContainerOptions,
    ) -> Result<ExecutionResult, Error> = container::run_in_container;
    let _: fn(
        &ContainerId,
        ExecutionRequest,
        SpawnInContainerOptions,
    ) -> Result<ValidationResult, Error> = container::validate_process;
}

#[test]
fn dev_json_api_is_public_and_operation_specific() {
    type JsonPhaseCall = fn(&str, dev::JsonOptions) -> Result<String, Error>;

    let _: fn(&str, dev::JsonOptions) -> Result<ExecutionResult, Error> = dev::run_json;
    let _: fn(&str, dev::JsonOptions) -> Result<MxcProcess, Error> = dev::spawn_json;
    let _: fn(&str, dev::PtyJsonOptions) -> Result<MxcPtyProcess, Error> = dev::spawn_with_pty_json;
    let _: fn(&str, dev::JsonOptions) -> Result<ExecutionResult, Error> =
        dev::run_in_container_json;
    let _: fn(&str, dev::JsonOptions) -> Result<MxcProcess, Error> = dev::spawn_in_container_json;
    let _: fn(&str, dev::PtyJsonOptions) -> Result<MxcPtyProcess, Error> =
        dev::spawn_in_container_with_pty_json;
    let _: [JsonPhaseCall; 9] = [
        dev::provision_container_json,
        dev::start_container_json,
        dev::stop_container_json,
        dev::deprovision_container_json,
        dev::validate_provision_json,
        dev::validate_start_json,
        dev::validate_stop_json,
        dev::validate_deprovision_json,
        dev::validate_process_json,
    ];

    let json = r#"{"version":"0.9.0-alpha","phase":"start","sandboxId":"nosuchbackend:abc123"}"#;
    let error = dev::validate_start_json(json, dev::JsonOptions::default()).unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsupportedContainment);
}

#[test]
fn typed_state_aware_requests_have_no_caller_schema_version() {
    let _ = ProvisionRequest::isolation_session(None);
    let _ = ProvisionRequest::wslc(None, None);
    let _ = ExecutionRequest::new("echo hello");
}

#[test]
fn typed_lifecycle_routes_by_sandbox_id() {
    let sandbox_id = ContainerId::parse("nosuchbackend:abc123").unwrap();
    let error = container::validate_start(&sandbox_id, StartOptions::default()).unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsupportedContainment);
}

#[test]
fn sandbox_id_rejects_values_that_cannot_cross_the_ffi_boundary() {
    for value in ["", "iso:valid\0suffix"] {
        let error = ContainerId::parse(value).unwrap_err();
        assert_eq!(error.code, ErrorCode::MalformedId);
    }
}

#[test]
fn run_lifecycle_json_rejects_one_shot_config() {
    // No `phase` field => one-shot config, not a lifecycle request.
    let json = r#"{"version":"0.9.0-alpha","process":{"commandLine":"echo hi"}}"#;
    let err = run_lifecycle_json(json, false, false).expect_err("one-shot must be rejected");
    assert_eq!(err.code, ErrorCode::MalformedRequest);
}

#[test]
fn run_lifecycle_json_rejects_non_dry_run_exec() {
    // A non-dry-run exec streams; it must be routed through execute_lifecycle_json, not
    // the envelope entry point.
    let json = r#"{"version":"0.9.0-alpha","phase":"exec","sandboxId":"isolationsession:abc","process":{"commandLine":"echo hi"}}"#;
    let err =
        run_lifecycle_json(json, false, false).expect_err("non-dry-run exec must be rejected");
    assert_eq!(err.code, ErrorCode::MalformedRequest);
    assert!(err.message.contains("exec"));
}

#[test]
fn run_lifecycle_json_malformed_json_is_malformed_request() {
    let err =
        run_lifecycle_json("{ not json", false, false).expect_err("bad JSON must be rejected");
    assert_eq!(err.code, ErrorCode::MalformedRequest);
}

#[test]
fn exact_provision_payload_diagnostics_survive_the_sdk_boundary() {
    for fields in [
        r#""appId":null"#,
        r#""appId":17"#,
        r#""appId":"first","appId":"second""#,
        r#""appIdd":"typo""#,
    ] {
        let json = format!(
            "{{\n  \"version\":\"0.9.0-alpha\",\n  \"phase\":\"provision\",\n  \
             \"containment\":\"isolation_session\",\n  \
             \"_comment\":\"typed payload diagnostic\",\n  \
             \"isolationSession\":{{\"provision\":{{{fields}}}}}\n}}"
        );
        let error = run_lifecycle_json(&json, true, true).unwrap_err();
        assert_eq!(error.code, ErrorCode::MalformedRequest, "{fields}");
        assert!(error.message.contains("isolationSession.provision"));
        assert!(error.message.contains("line "));
        assert!(error.message.contains("column "));
        assert!(error.operation.is_none());
        assert!(error.native_code.is_none());
    }
}

#[cfg(all(target_os = "windows", feature = "isolation_session"))]
#[test]
fn typed_provision_payload_is_validated_without_running_a_lifecycle() {
    for app_id in ["", "example"] {
        let json = serde_json::json!({
            "version": "0.9.0-alpha",
            "phase": "provision",
            "containment": "isolation_session",
            "network": {"egress":{"default":"allow"},"ingress":{"default":"allow","hostLoopback":"allow"}},
            "isolationSession": {"provision": {
                "appId": app_id
            }},
        })
        .to_string();
        let result = run_lifecycle_json(&json, true, true).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&result).unwrap(),
            serde_json::json!({"result": {}})
        );
    }
    let json = serde_json::json!({
        "version": "0.9.0-alpha",
        "phase": "provision",
        "containment": "isolation_session",
        "network": {"egress":{"default":"allow"},"ingress":{"default":"allow","hostLoopback":"allow"}},
        "isolationSession": {"provision": {
            "appId": "x".repeat(257)
        }},
    })
    .to_string();
    let error = run_lifecycle_json(&json, true, true).unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyValidation);
    assert_eq!(
        error.message,
        "appId must be at most 256 characters (got 257)"
    );
    assert!(error.operation.is_none());
    assert!(error.native_code.is_none());
}

#[test]
fn execute_lifecycle_rejects_non_exec_phase() {
    let json = r#"{"version":"0.9.0-alpha","phase":"provision","containment":"isolation_session"}"#;
    // `MxcProcess` is not `Debug`, so match rather than `expect_err`.
    match execute_lifecycle_json(json, false) {
        Ok(_) => panic!("a provision request is not an exec"),
        Err(err) => assert_eq!(err.code, ErrorCode::MalformedRequest),
    }
}

#[test]
fn execute_lifecycle_rejects_container_request() {
    let json = r#"{"version":"0.9.0-alpha","process":{"commandLine":"echo hi"}}"#;
    match execute_lifecycle_json(json, false) {
        Ok(_) => panic!("one-shot must be rejected"),
        Err(err) => assert_eq!(err.code, ErrorCode::MalformedRequest),
    }
}

// A non-provision phase resolves the backend from the `sandbox_id` prefix, so an
// unregistered prefix deterministically yields `unsupported_containment` —
// independent of build features (`isolation_session` on/off) and host
// capability, and with no backend side effects. (A real `isolation_session`
// provision is intentionally avoided here: its outcome varies by feature/host —
// unsupported_phase / backend_unavailable / an actual provisioned sandbox — so
// it is neither deterministic nor side-effect-free. Real lifecycle runs are
// covered by the host-gated executor E2E suites.)
#[test]
fn unregistered_backend_prefix_is_unsupported_containment() {
    let json = r#"{"version":"0.9.0-alpha","phase":"start","sandboxId":"nosuchbackend:abc123"}"#;
    let err = run_lifecycle_json(json, false, false)
        .expect_err("an unregistered sandbox-id prefix has no backend");
    assert_eq!(err.code, ErrorCode::UnsupportedContainment);
}

/// Without the opt-in, an experimental backend is refused — and the refusal is
/// host- and feature-independent, because `require_experimental_optin` runs
/// before backend dispatch on every platform.
#[test]
fn experimental_backend_is_refused_without_the_optin() {
    let json = r#"{"version":"1.1.0-alpha","phase":"provision","containment":"windows_sandbox"}"#;
    let err = run_lifecycle_json(json, true, false)
        .expect_err("an experimental backend without the opt-in must be refused");
    assert_eq!(err.code, ErrorCode::BackendUnavailable);
    assert!(
        err.message.contains("experimental"),
        "the refusal should say what is missing, got: {}",
        err.message
    );
}

/// With the opt-in, the same request gets **past** the gate.
///
/// The assertion is deliberately "not `BackendUnavailable`" rather than a
/// specific success: what happens next varies by host and build features (a dry
/// run on Windows, `unsupported_phase` elsewhere), and pinning that would make
/// this a host test. What it discriminates is the thing this change adds — if
/// the parameter were dropped on the way down, the gate would still refuse and
/// this fails. A dry run keeps it side-effect-free.
#[test]
fn the_optin_admits_an_experimental_backend() {
    let json = r#"{"version":"1.1.0-alpha","phase":"provision","containment":"windows_sandbox"}"#;
    if let Err(err) = run_lifecycle_json(json, true, true) {
        assert_ne!(
            err.code,
            ErrorCode::BackendUnavailable,
            "the opt-in was passed, so the experimental gate must not refuse: {}",
            err.message
        );
    }
}

#[cfg(target_os = "windows")]
#[test]
fn windows_sandbox_rejects_writable_payload_shares_before_provision() {
    let executable = std::env::current_exe().unwrap();
    let payload = executable.parent().unwrap();
    for source in [payload, payload.parent().unwrap()] {
        let request = serde_json::json!({
            "version": "1.1.0-alpha",
            "phase": "provision",
            "containment": "windows_sandbox",
            "filesystem": { "readwritePaths": [source] }
        });
        let error = dev::validate_provision_json(
            &request.to_string(),
            dev::JsonOptions { experimental: true },
        )
        .expect_err("a writable payload share must fail before provisioning");
        assert_eq!(error.code, ErrorCode::PolicyValidation);
        assert!(
            error
                .message
                .contains("overlaps Windows Sandbox payload directory"),
            "{}",
            error.message
        );
    }
}

/// The gate's refusal names no failing call, because no platform API is in
/// flight when it fires — the same shape a malformed request produces. It
/// offers no hint either.
#[test]
fn the_refusal_carries_no_api_call_detail() {
    let json = r#"{"version":"1.1.0-alpha","phase":"provision","containment":"windows_sandbox"}"#;
    let err = run_lifecycle_json(json, true, false).expect_err("must be refused");
    assert_eq!(err.operation, None);
    assert_eq!(err.native_code, None);
    assert_eq!(err.remediation, None);
}

/// The **streaming** entry point honours the opt-in too, not just the envelope
/// one.
///
/// Both are needed: they take separate paths to the same gate, so a change that
/// hardcoded the flag in only one of them would leave the other's tests green.
/// A `wsb:` id routes to Windows MxcProcess, which has no streaming-exec arm — so
/// once past the gate it lands on `unsupported_phase`, and the two outcomes are
/// distinguishable without a host, a feature, or any backend work. (A `wslc:`
/// id would not discriminate: its feature-off arm also answers
/// `backend_unavailable`, which is the very code the gate returns.)
#[test]
fn exec_honours_the_optin_on_its_own_path() {
    let json = r#"{"version":"1.1.0-alpha","phase":"exec","sandboxId":"wsb:0a1b2c3d","process":{"commandLine":"echo hi"}}"#;

    match execute_lifecycle_json(json, false) {
        Ok(_) => panic!("without the opt-in the gate must refuse"),
        Err(err) => assert_eq!(err.code, ErrorCode::BackendUnavailable),
    }

    match execute_lifecycle_json(json, true) {
        Ok(_) => panic!("windows_sandbox serves no streaming exec"),
        Err(err) => assert_ne!(
            err.code,
            ErrorCode::BackendUnavailable,
            "the opt-in was passed, so the gate must not refuse: {}",
            err.message
        ),
    }
}
