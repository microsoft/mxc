// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// Compatibility preference; does not control Required telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TelemetryConfig {
    /// Preserved in the request; Required collection ignores this value.
    pub enabled: Option<bool>,
}

/// Invocation controls for captured container execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunOptions {
    /// Compatibility preference; does not control Required telemetry.
    pub telemetry: Option<TelemetryConfig>,
}

/// Invocation controls for spawning a live process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpawnOptions {
    /// Compatibility preference; does not control Required telemetry.
    pub telemetry: Option<TelemetryConfig>,
}

/// Invocation controls for spawning a caller-controlled terminal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpawnWithPtyOptions {
    /// Compatibility preference; does not control Required telemetry.
    pub telemetry: Option<TelemetryConfig>,
    pub size: crate::sandbox::MxcPtySize,
}

/// How [`spawn_with_extended_options`](crate::v1::spawn_with_extended_options) connects the workload's stdin, stdout, and stderr.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpawnStdio {
    /// New pipes the caller reads and writes through [`MxcProcess`](crate::v1::MxcProcess), as with `spawn`.
    #[default]
    Pipes,
    /// The calling process's own stdin, stdout, and stderr.
    Inherit,
}

/// The caller's OpenTelemetry span, independent of sandbox policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaunchTraceContext {
    /// OpenTelemetry TraceId, using the UUID's 16 bytes without UUID byte swapping.
    pub trace_id: uuid::Uuid,
    /// OpenTelemetry SpanId in big-endian numeric order.
    pub span_id: u64,
}

/// Invocation controls for spawn_with_extended_options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpawnExtendedOptions {
    /// Per-invocation telemetry opt-in, subject to consent and policy.
    pub telemetry: Option<TelemetryConfig>,
    pub stdio: SpawnStdio,
    /// Caller-generated identifier for local Windows BaseContainer launch ETW.
    ///
    /// This prototype control is independent of product telemetry and is not
    /// serialized into sandbox policy. Other backends reject it.
    pub launch_correlation_id: Option<uuid::Uuid>,
    /// Actual caller span for local Windows BaseContainer launch ETW.
    /// Both IDs must be nonzero. Other backends reject this control.
    pub launch_trace_context: Option<LaunchTraceContext>,
}

/// Invocation controls for provisioning a container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisionOptions {
    pub telemetry: Option<TelemetryConfig>,
}
/// Invocation controls for starting a container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StartOptions {
    pub telemetry: Option<TelemetryConfig>,
}
/// Invocation controls for stopping a container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StopOptions {
    pub telemetry: Option<TelemetryConfig>,
}
/// Invocation controls for releasing a container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeprovisionOptions {
    pub telemetry: Option<TelemetryConfig>,
}
/// Invocation controls for live execution in an existing container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpawnInContainerOptions {
    pub telemetry: Option<TelemetryConfig>,
}
/// Invocation controls for captured execution in an existing container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunInContainerOptions {
    pub telemetry: Option<TelemetryConfig>,
}
/// Invocation controls for a terminal in an existing container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpawnInContainerWithPtyOptions {
    pub telemetry: Option<TelemetryConfig>,
    pub size: crate::sandbox::MxcPtySize,
}
