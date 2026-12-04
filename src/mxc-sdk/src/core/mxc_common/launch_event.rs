// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Opt-in local diagnostics, separate from the routed Microsoft.MXC provider.

use std::sync::Mutex;

use windows::Win32::Foundation::{FILETIME, HANDLE};
use windows::Win32::System::Threading::GetProcessTimes;

use super::error::WxcError;
use super::process_util::process_image_path;

tracelogging::define_provider!(LAUNCH_PROVIDER, "Microsoft.MXC.LaunchDiagnostics");

// Hold this only across register/write/unregister, never across process execution.
static REGISTRATION: Mutex<()> = Mutex::new(());

struct Registration;

impl Drop for Registration {
    fn drop(&mut self) {
        LAUNCH_PROVIDER.unregister();
    }
}

pub(crate) fn emit(
    correlation_id: Option<uuid::Uuid>,
    trace_context: Option<crate::options::LaunchTraceContext>,
    process: HANDLE,
    pid: u32,
) -> Result<(), WxcError> {
    if correlation_id.is_none() && trace_context.is_none() {
        return Ok(());
    }
    let correlation_id = correlation_id.map(|id| id.to_string()).unwrap_or_default();
    let trace_id = trace_context
        .map(|context| context.trace_id.simple().to_string())
        .unwrap_or_default();
    let span_id = trace_context
        .map(|context| format!("{:016x}", context.span_id))
        .unwrap_or_default();
    let image = process_image_path(process)
        .map_err(|error| WxcError::Process(format!("launch image query failed: {error}")))?;
    let caller = std::env::current_exe()
        .map_err(|error| WxcError::Process(format!("caller image query failed: {error}")))?;
    let process_name = image
        .file_name()
        .ok_or_else(|| WxcError::Process("launch image has no filename".into()))?
        .to_string_lossy();
    let caller_name = caller
        .file_name()
        .ok_or_else(|| WxcError::Process("caller image has no filename".into()))?
        .to_string_lossy();
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: The caller owns the suspended child's live process handle and
    // all output pointers refer to writable local FILETIMEs.
    unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) }
        .map_err(|error| {
            WxcError::Process(format!("launch creation-time query failed: {error}"))
        })?;
    let creation_time =
        (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    let _lock = REGISTRATION
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    // SAFETY: Static provider storage outlives callbacks; the lock serializes
    // registration and the guard unregisters before this library can unload.
    let status = unsafe { LAUNCH_PROVIDER.register() };
    if status != 0 {
        return Err(WxcError::Initialization(format!(
            "launch ETW provider registration failed: Win32 {status}"
        )));
    }
    let _registration = Registration;
    let status = tracelogging::write_event!(
        LAUNCH_PROVIDER,
        "MXC.ProcessLaunch",
        level(Informational),
        keyword(0x1),
        str8("CorrelationId", &correlation_id),
        str8("TraceId", &trace_id),
        str8("SpanId", &span_id),
        u32("CallerPid", &std::process::id()),
        str8("CallerProcessName", caller_name.as_bytes()),
        u32("ProcessId", &pid),
        str8("ProcessName", process_name.as_bytes()),
        u64("ProcessCreationTime", &creation_time),
        str8("SandboxKind", "BaseContainer"),
        str8("Phase", "BeforeResume"),
    );
    if status != 0 {
        return Err(WxcError::Process(format!(
            "launch ETW event write failed: Win32 {status}"
        )));
    }
    Ok(())
}
