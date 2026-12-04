// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests that drive the `mxc_ffi` C ABI as an external consumer
//! would — constructing C strings, calling the `extern "C"` entry points, and
//! freeing the results.

#[cfg(target_os = "linux")]
#[path = "../../../mxc-sdk/tests/support/linux_host_tests.rs"]
mod linux_host_tests;

use std::ffi::{CStr, CString};
use std::ptr;

use mxc_ffi::{
    mxc_available_backends_json, mxc_error_detail_free, mxc_platform_support_json, mxc_run_json,
    mxc_run_result_free, mxc_sandbox_stderr_closer, mxc_sandbox_stdout_closer,
    mxc_sandbox_warnings_json, mxc_spawn_json, mxc_stream_closer_close, mxc_stream_closer_free,
    mxc_string_free, mxc_version, MxcErrorDetail, MxcRunResult, MxcSandbox,
};
#[cfg(target_os = "windows")]
use mxc_ffi::{mxc_probe_request_json, mxc_probe_request_json_with_error};

/// An empty, all-null result to hand to `mxc_run_json`.
fn zeroed_result() -> MxcRunResult {
    // SAFETY: `MxcRunResult` is `repr(C)` of `i32`s and nullable pointers, so an
    // all-zero value is valid (null pointers, zero status).
    unsafe { std::mem::zeroed() }
}

#[test]
fn extern_run_json_rejects_malformed_request() {
    let request = CString::new("not json").unwrap();
    let mut out = zeroed_result();
    // SAFETY: valid C string and a valid out pointer.
    let status = unsafe { mxc_run_json(request.as_ptr(), 0, &mut out) };

    assert_eq!(status, mxc_ffi::MXC_STATUS_MALFORMED_REQUEST);
    assert_eq!(out.status, status);
    assert!(!out.error.message_utf8.is_null());
    // SAFETY: the message is a valid C string filled by `mxc_run_json`.
    let msg = unsafe { CStr::from_ptr(out.error.message_utf8) }
        .to_str()
        .unwrap();
    assert!(!msg.is_empty(), "unexpected message: {msg}");
    assert!(out.stdout_utf8.is_null());

    // SAFETY: `out` was filled by `mxc_run_json`; frees its owned strings.
    unsafe { mxc_run_result_free(&mut out) };
    assert!(out.error.message_utf8.is_null());
}

#[test]
fn extern_version_matches_crate() {
    let p = mxc_version();
    assert!(!p.is_null());
    // SAFETY: `mxc_version` returns a valid static C string (never freed).
    let v = unsafe { CStr::from_ptr(p) }.to_str().unwrap();
    assert_eq!(v, env!("CARGO_PKG_VERSION"));
}

#[test]
fn extern_discovery_returns_owned_json() {
    let backends = mxc_available_backends_json();
    assert!(!backends.is_null());
    // SAFETY: the entry point returned a valid owned C string.
    let backends_json = unsafe { CStr::from_ptr(backends) }.to_str().unwrap();
    let backends_value: serde_json::Value = serde_json::from_str(backends_json).unwrap();
    assert!(backends_value.is_array());
    for capability in backends_value
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|backend| backend.get("capabilities"))
        .flat_map(|capabilities| capabilities.as_array().into_iter().flatten())
    {
        assert!(matches!(
            capability.as_str(),
            Some(
                "captureDenials"
                    | "filesystemDeniedPaths"
                    | "filesystemEnumeratePaths"
                    | "ingressHostLoopbackAllow"
                    | "proxyEnforcement"
                    | "identitylessLoopbackProxy"
            )
        ));
    }

    // SAFETY: the string is an owned result from the FFI.
    unsafe { mxc_string_free(backends) };
}

#[test]
fn extern_platform_support_returns_owned_json() {
    #[cfg(target_os = "linux")]
    if !linux_host_tests::enabled() {
        return;
    }

    let support = mxc_platform_support_json();
    assert!(!support.is_null());
    // SAFETY: the entry point returned a valid owned C string.
    let support_json = unsafe { CStr::from_ptr(support) }.to_str().unwrap();
    let support_value: serde_json::Value = serde_json::from_str(support_json).unwrap();
    assert!(support_value.get("isSupported").is_some());
    assert!(support_value.get("availableMethods").is_some());

    // SAFETY: the string is an owned result from the FFI.
    unsafe { mxc_string_free(support) };
}

#[cfg(target_os = "windows")]
#[test]
fn extern_request_probe_parses_and_returns_owned_json() {
    let request = CString::new(
        r#"{
            "version": "0.9.0-alpha",
            "containment": "processcontainer",
            "process": { "commandLine": "cmd /c exit 0" }
        }"#,
    )
    .unwrap();

    // SAFETY: the request is a valid NUL-terminated UTF-8 string.
    let output = unsafe { mxc_probe_request_json(request.as_ptr()) };
    assert!(!output.is_null());
    // SAFETY: a non-null probe result is an owned NUL-terminated UTF-8 string.
    let json = unsafe { CStr::from_ptr(output) }.to_str().unwrap();
    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    assert!(value.get("warnings").is_some());
    assert!(value.get("probes").is_some());

    // SAFETY: `output` is an owned result from the FFI.
    unsafe { mxc_string_free(output) };
}

#[cfg(target_os = "windows")]
#[test]
fn extern_request_probe_accepts_null_as_default_request() {
    // SAFETY: null is the documented default-request input.
    let output = unsafe { mxc_probe_request_json(ptr::null()) };
    assert!(!output.is_null());
    // SAFETY: `output` is an owned result from the FFI.
    unsafe { mxc_string_free(output) };
}

#[cfg(target_os = "windows")]
#[test]
fn extern_request_probe_rejects_malformed_and_unsupported_requests() {
    for (request, expected_status, expected_detail) in [
        (
            "not json",
            mxc_ffi::MXC_STATUS_MALFORMED_REQUEST,
            "Configuration parse error",
        ),
        (
            r#"{
            "version": "0.9.0-alpha",
            "containment": "wslc",
            "process": { "commandLine": "echo hi" }
        }"#,
            mxc_ffi::MXC_STATUS_UNSUPPORTED_CONTAINMENT,
            "ProcessContainer",
        ),
        (
            r#"{
            "version": "0.9.0-alpha",
            "phase": "exec",
            "sandboxId": "wslc:test",
            "process": { "commandLine": "echo hi" }
        }"#,
            mxc_ffi::MXC_STATUS_MALFORMED_REQUEST,
            "one-shot",
        ),
    ] {
        let request = CString::new(request).unwrap();
        let mut output = ptr::null_mut();
        // SAFETY: this all-null representation is valid for MxcErrorDetail.
        let mut error: MxcErrorDetail = unsafe { std::mem::zeroed() };
        // SAFETY: the request is a valid NUL-terminated UTF-8 string.
        let status =
            unsafe { mxc_probe_request_json_with_error(request.as_ptr(), &mut output, &mut error) };
        assert_eq!(status, expected_status);
        assert!(output.is_null());
        assert!(!error.message_utf8.is_null());
        // SAFETY: the detailed probe filled a valid owned C string.
        let message = unsafe { CStr::from_ptr(error.message_utf8) }.to_string_lossy();
        assert!(
            message.contains(expected_detail),
            "unexpected detail for status {status}: {message}"
        );
        // SAFETY: the detailed probe initialized this owned error detail.
        unsafe { mxc_error_detail_free(&mut error) };

        // The compatibility ABI remains null-only for existing consumers.
        // SAFETY: the request remains a valid NUL-terminated UTF-8 string.
        assert!(unsafe { mxc_probe_request_json(request.as_ptr()) }.is_null());
    }
}

#[cfg(target_os = "windows")]
#[test]
fn extern_request_probe_rejects_the_removed_private_interchange() {
    let request = CString::new(
        r#"{
            "policy": {},
            "command": "cmd /c exit 0",
            "containment": { "type": "processContainer" }
        }"#,
    )
    .unwrap();
    let mut output = ptr::null_mut();
    // SAFETY: this all-null representation is valid for MxcErrorDetail.
    let mut error: MxcErrorDetail = unsafe { std::mem::zeroed() };

    // SAFETY: the request is a valid C string and both out-parameters are writable.
    let status =
        unsafe { mxc_probe_request_json_with_error(request.as_ptr(), &mut output, &mut error) };

    assert_eq!(status, mxc_ffi::MXC_STATUS_MALFORMED_REQUEST);
    assert!(output.is_null());
    assert!(!error.message_utf8.is_null());
    // SAFETY: the detailed probe initialized this owned error detail.
    unsafe { mxc_error_detail_free(&mut error) };
}

#[cfg(target_os = "windows")]
#[test]
fn extern_v1_request_probe_rejects_non_process_container() {
    let request = CString::new(
        r#"{
            "version": "1.0.0",
            "containment": "wslc",
            "process": { "commandLine": "echo hi" },
            "wslc": { "image": "python:3.12" }
        }"#,
    )
    .unwrap();
    let mut output = ptr::null_mut();
    // SAFETY: this all-null representation is valid for MxcErrorDetail.
    let mut error: MxcErrorDetail = unsafe { std::mem::zeroed() };

    // SAFETY: the request is a valid C string and both out-parameters are writable.
    let status =
        unsafe { mxc_probe_request_json_with_error(request.as_ptr(), &mut output, &mut error) };

    assert_eq!(status, mxc_ffi::MXC_STATUS_UNSUPPORTED_CONTAINMENT);
    assert!(output.is_null());
    assert!(!error.message_utf8.is_null());
    // SAFETY: the detailed probe filled a valid owned C string.
    let message = unsafe { CStr::from_ptr(error.message_utf8) }.to_string_lossy();
    assert!(message.contains("got wslc"), "unexpected detail: {message}");
    // SAFETY: the FFI call initialized this owned error detail.
    unsafe { mxc_error_detail_free(&mut error) };
}

#[test]
fn extern_streaming_warning_and_closer_preconditions_are_safe() {
    let mut warnings = ptr::dangling_mut();
    // SAFETY: null sandbox/closer handles are deliberate precondition tests;
    // warnings points to writable pointer storage.
    unsafe {
        assert_eq!(
            mxc_sandbox_warnings_json(ptr::null_mut(), &mut warnings),
            mxc_ffi::MXC_STATUS_NULL_ARGUMENT
        );
        assert!(warnings.is_null());
        assert!(mxc_sandbox_stdout_closer(ptr::null_mut()).is_null());
        assert!(mxc_sandbox_stderr_closer(ptr::null_mut()).is_null());
        assert_eq!(
            mxc_stream_closer_close(ptr::null_mut()),
            mxc_ffi::MXC_STATUS_NULL_ARGUMENT
        );
        mxc_stream_closer_free(ptr::null_mut());
    }
}

/// Run a raw JSON request that is expected to fail, returning its status and
/// message after freeing the populated result.
fn run_json_failure(json: &str) -> (i32, String) {
    let request = CString::new(json).unwrap();
    let mut out = zeroed_result();
    // SAFETY: valid C string and output storage.
    let status = unsafe { mxc_run_json(request.as_ptr(), 0, &mut out) };
    assert_eq!(out.status, status);
    assert!(out.stdout_utf8.is_null());
    assert!(!out.error.message_utf8.is_null());
    // SAFETY: failures populate an owned message.
    let message = unsafe { CStr::from_ptr(out.error.message_utf8) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: `out` was filled by `mxc_run_json`; failures must be freed too.
    unsafe { mxc_run_result_free(&mut out) };
    (status, message)
}

#[test]
fn extern_run_json_rejects_null_result_before_parsing() {
    // Invalid UTF-8 would win if the request were parsed before the mandatory
    // result pointer was checked.
    let invalid_utf8 = [0xff_u8, 0];
    // SAFETY: the byte buffer is NUL-terminated and the result pointer is null.
    let status = unsafe { mxc_run_json(invalid_utf8.as_ptr().cast(), 0, ptr::null_mut()) };

    assert_eq!(status, mxc_ffi::MXC_STATUS_NULL_ARGUMENT);
}

#[test]
fn extern_run_json_reports_null_and_invalid_utf8_requests() {
    let mut out = zeroed_result();
    // SAFETY: the null request is deliberate; the output storage is valid.
    let status = unsafe { mxc_run_json(ptr::null(), 0, &mut out) };
    assert_eq!(status, mxc_ffi::MXC_STATUS_NULL_ARGUMENT);
    assert_eq!(out.status, status);
    // SAFETY: `out` was filled by `mxc_run_json`.
    unsafe { mxc_run_result_free(&mut out) };

    let invalid_utf8 = [0xff_u8, 0];
    let mut out = zeroed_result();
    // SAFETY: NUL-terminated bytes and valid output storage.
    let status = unsafe { mxc_run_json(invalid_utf8.as_ptr().cast(), 0, &mut out) };
    assert_eq!(status, mxc_ffi::MXC_STATUS_INVALID_UTF8);
    assert_eq!(out.status, status);
    // SAFETY: `out` was filled by `mxc_run_json`.
    unsafe { mxc_run_result_free(&mut out) };
}

#[test]
fn extern_run_json_rejects_lifecycle_envelopes() {
    let (status, message) =
        run_json_failure(r#"{"version":"1.0.0","phase":"start","sandboxId":"iso:example"}"#);

    assert_eq!(status, mxc_ffi::MXC_STATUS_MALFORMED_REQUEST);
    assert!(message.contains("one-shot"), "{message}");
}

#[test]
fn extern_run_json_rejects_unregistered_versions() {
    let (status, message) =
        run_json_failure(r#"{"version":"0.6.1-alpha","process":{"commandLine":"echo hello"}}"#);

    assert_eq!(status, mxc_ffi::MXC_STATUS_MALFORMED_REQUEST);
    assert!(
        message.contains("Unsupported contract version"),
        "{message}"
    );
}

#[test]
fn extern_spawn_json_clears_error_and_rejects_null_handle_before_parsing() {
    let mut error = MxcErrorDetail {
        message_utf8: ptr::dangling_mut(),
        operation_utf8: ptr::dangling_mut(),
        native_code_utf8: ptr::dangling_mut(),
        remediation_utf8: ptr::dangling_mut(),
        details_json_utf8: ptr::dangling_mut(),
    };
    let invalid_utf8 = [0xff_u8, 0];
    // SAFETY: the error storage is writable and holds no live detail; the null
    // handle pointer is deliberate.
    let status =
        unsafe { mxc_spawn_json(invalid_utf8.as_ptr().cast(), 0, ptr::null_mut(), &mut error) };

    assert_eq!(status, mxc_ffi::MXC_STATUS_NULL_ARGUMENT);
    assert!(error.message_utf8.is_null());
    assert!(error.operation_utf8.is_null());
    assert!(error.native_code_utf8.is_null());
    assert!(error.remediation_utf8.is_null());
    assert!(error.details_json_utf8.is_null());
}

#[test]
fn extern_spawn_json_failure_returns_no_handle_and_an_owned_error() {
    let request = CString::new("not json").unwrap();
    let mut handle: *mut MxcSandbox = ptr::dangling_mut();
    // SAFETY: an all-null detail is the empty shape.
    let mut error: MxcErrorDetail = unsafe { std::mem::zeroed() };
    // SAFETY: valid request and output storage.
    let status = unsafe { mxc_spawn_json(request.as_ptr(), 0, &mut handle, &mut error) };

    assert_eq!(status, mxc_ffi::MXC_STATUS_MALFORMED_REQUEST);
    assert!(handle.is_null());
    assert!(!error.message_utf8.is_null());
    // SAFETY: the detail was filled by `mxc_spawn_json`.
    unsafe { mxc_error_detail_free(&mut error) };
    assert!(error.message_utf8.is_null());
}

#[test]
fn extern_merged_pipes_rejects_unsupported_backend() {
    let request = CString::new(
        r#"{"version":"1.0.0","containment":"lxc","process":{"commandLine":"must-not-run"}}"#,
    )
    .unwrap();
    let mut handle = ptr::dangling_mut();
    // SAFETY: all-null pointers are an empty error detail.
    let mut error: MxcErrorDetail = unsafe { std::mem::zeroed() };
    // SAFETY: valid request and writable output storage.
    let status = unsafe {
        mxc_ffi::mxc_spawn_extended_json(
            request.as_ptr(),
            0,
            mxc_ffi::MXC_SPAWN_STDIO_MERGED_PIPES,
            &mut handle,
            &mut error,
        )
    };
    assert!(handle.is_null());
    // SAFETY: the refused spawn returned an owned error string.
    let message = unsafe { CStr::from_ptr(error.message_utf8) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: the error was initialized by the entry point and is no longer borrowed.
    unsafe { mxc_error_detail_free(&mut error) };
    assert_eq!(
        status,
        mxc_ffi::MXC_STATUS_UNSUPPORTED_CONTAINMENT,
        "{message}"
    );
    assert!(
        message.contains("merged-stdio") && message.contains("lxc"),
        "{message}"
    );
}

#[cfg(target_os = "windows")]
#[test]
#[ignore = "requires a PSEC-capable Windows host"]
fn extern_merged_pipes_transfers_native_stdio() {
    use std::io::{Read, Write};
    use std::os::windows::io::FromRawHandle;

    struct Sandbox(*mut MxcSandbox);
    impl Drop for Sandbox {
        fn drop(&mut self) {
            // SAFETY: this guard exclusively owns the successful spawn's handle.
            unsafe { mxc_ffi::mxc_sandbox_free(self.0) };
        }
    }

    let workspace = tempfile::tempdir().unwrap();
    let request = CString::new(serde_json::json!({
        "version": "1.0.0",
        "containment": "processcontainer",
        "process": {
            "commandLine": "cmd.exe /d /c \"more & echo out-1& echo err-1 1>&2& echo out-2& echo err-2 1>&2& exit /b 7\"",
            "cwd": workspace.path(),
            "timeout": 30000,
        },
        "filesystem": {
            "readwritePaths": [workspace.path()],
            "readonlyPaths": [std::env::var("SystemRoot").unwrap()],
        },
    }).to_string()).unwrap();
    let mut handle = ptr::null_mut();
    // SAFETY: all-null pointers are an empty error detail.
    let mut error: MxcErrorDetail = unsafe { std::mem::zeroed() };
    // SAFETY: valid request and writable output storage.
    let status = unsafe {
        mxc_ffi::mxc_spawn_extended_json(
            request.as_ptr(),
            0,
            mxc_ffi::MXC_SPAWN_STDIO_MERGED_PIPES,
            &mut handle,
            &mut error,
        )
    };
    let sandbox = Sandbox(handle);
    let message = if error.message_utf8.is_null() {
        String::new()
    } else {
        // SAFETY: the entry point initialized this owned error string.
        unsafe { CStr::from_ptr(error.message_utf8) }
            .to_string_lossy()
            .into_owned()
    };
    // SAFETY: the entry point initialized the error detail.
    unsafe { mxc_error_detail_free(&mut error) };
    assert_eq!(status, mxc_ffi::MXC_STATUS_SUCCESS, "{message}");
    assert!(!sandbox.0.is_null());
    let mut stdio = mxc_ffi::MxcNativeStdio {
        stdin_handle: 0,
        stdout_handle: 0,
        stderr_handle: 0,
    };
    // SAFETY: exclusively borrowed live sandbox and writable stdio output.
    assert_eq!(
        unsafe { mxc_ffi::mxc_sandbox_take_native_stdio(sandbox.0, &mut stdio) },
        mxc_ffi::MXC_STATUS_SUCCESS
    );
    assert_ne!(stdio.stdin_handle, 0);
    assert_ne!(stdio.stdout_handle, 0);
    // SAFETY: these are distinct owned pipe handles transferred once by the FFI.
    let mut stdin = unsafe { std::fs::File::from_raw_handle(stdio.stdin_handle as _) };
    // SAFETY: stdout ownership is transferred to this File, independently of stdin.
    let mut stdout = unsafe { std::fs::File::from_raw_handle(stdio.stdout_handle as _) };
    assert_eq!(stdio.stderr_handle, 0);
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut output = String::new();
        let result = stdout.read_to_string(&mut output).map(|_| output);
        let _ = sender.send(result);
    });
    stdin.write_all(b"ping-pong\r\n").unwrap();
    drop(stdin);
    let output = receiver
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("native merged pipe must reach EOF while the sandbox handle is live")
        .unwrap();
    assert_eq!(
        output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>(),
        ["ping-pong", "out-1", "err-1", "out-2", "err-2"]
    );
    let mut exit = 0;
    let mut timed_out = 0;
    // SAFETY: exclusively borrowed live sandbox and writable result storage.
    assert_eq!(
        unsafe { mxc_ffi::mxc_sandbox_wait(sandbox.0, &mut exit, &mut timed_out) },
        mxc_ffi::MXC_STATUS_SUCCESS
    );
    assert_eq!((exit, timed_out), (7, 0));
}

/// A real run requires a host backend; on Windows that means an elevated,
/// PSEC-capable Windows host, so this is `#[ignore]`d.
#[cfg(target_os = "windows")]
#[test]
#[ignore = "requires a PSEC-capable Windows host"]
fn extern_run_executes_command() {
    let container_id = format!(
        "ffi-json-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let request = CString::new(
        serde_json::json!({
            "version": "1.0.0",
            "containerId": container_id,
            "process": { "commandLine": "cmd /c echo hello-ffi" },
            "filesystem": { "readwritePaths": ["C:\\Windows\\Temp"] },
        })
        .to_string(),
    )
    .unwrap();
    let mut out = zeroed_result();
    // SAFETY: valid C string and a valid out pointer.
    let status = unsafe { mxc_run_json(request.as_ptr(), 0, &mut out) };

    assert_eq!(status, mxc_ffi::MXC_STATUS_SUCCESS, "status={status}");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.timed_out, 0);
    // SAFETY: on success `stdout_utf8` is a valid C string.
    let stdout = unsafe { CStr::from_ptr(out.stdout_utf8) }.to_str().unwrap();
    assert!(stdout.contains("hello-ffi"), "stdout={stdout}");

    // SAFETY: `out` was filled by `mxc_run_json`.
    unsafe { mxc_run_result_free(&mut out) };
}

/// Pins that `mxc_spawn_json` reaches the LXC backend rather than refusing
/// the containment.
///
/// The empty distribution makes LXC refuse before creating a container, so the
/// result is the same on every Linux host.
#[cfg(target_os = "linux")]
#[test]
fn extern_spawn_json_reaches_the_lxc_backend() {
    let request = CString::new(
        r#"{
            "version": "1.0.0",
            "containment": "lxc",
            "process": { "commandLine": "echo hello-lxc" },
            "network": {
                "egress": { "default": "deny" },
                "ingress": { "default": "deny", "hostLoopback": "deny" }
            },
            "lxc": { "distribution": "", "release": "" }
        }"#,
    )
    .unwrap();
    let mut handle: *mut MxcSandbox = ptr::null_mut();
    // SAFETY: `MxcErrorDetail` contains integers and nullable pointers.
    let mut error: MxcErrorDetail = unsafe { std::mem::zeroed() };
    // SAFETY: valid request and writable fresh out-parameters.
    let status = unsafe { mxc_spawn_json(request.as_ptr(), 0, &mut handle, &mut error) };

    assert_ne!(
        status,
        mxc_ffi::MXC_STATUS_UNSUPPORTED_CONTAINMENT,
        "the engine must route LXC to a real backend arm on Linux"
    );
    assert!(handle.is_null());
    // SAFETY: the message is a valid C string filled by `mxc_spawn_json`.
    let message = unsafe { CStr::from_ptr(error.message_utf8) }
        .to_str()
        .unwrap();
    // Only the LXC backend produces a message opening with `LXC`.
    assert!(message.starts_with("LXC"), "unexpected message: {message}");

    // SAFETY: `error` was filled by `mxc_spawn_json`.
    unsafe { mxc_error_detail_free(&mut error) };
}

#[test]
fn lifecycle_buffered_execution_rejects_bad_inputs_and_frees_details() {
    use mxc_ffi::mxc_exec_state_aware_capture_json;
    let mut handle = ptr::null_mut();
    let mut detail: MxcErrorDetail = unsafe { std::mem::zeroed() };
    let status =
        unsafe { mxc_exec_state_aware_capture_json(ptr::null(), 0, &mut handle, &mut detail) };
    assert_eq!(status, mxc_ffi::MXC_STATUS_NULL_ARGUMENT);
    assert!(handle.is_null());
    unsafe { mxc_error_detail_free(&mut detail) };
    assert!(detail.message_utf8.is_null());
    let invalid = CString::new(vec![0xff]).unwrap();
    let status =
        unsafe { mxc_exec_state_aware_capture_json(invalid.as_ptr(), 0, &mut handle, &mut detail) };
    assert_eq!(status, mxc_ffi::MXC_STATUS_INVALID_UTF8);
    unsafe { mxc_error_detail_free(&mut detail) };
    assert!(detail.message_utf8.is_null());
    let status = unsafe {
        mxc_exec_state_aware_capture_json(invalid.as_ptr(), 0, ptr::null_mut(), ptr::null_mut())
    };
    assert_eq!(status, mxc_ffi::MXC_STATUS_NULL_ARGUMENT);
}
