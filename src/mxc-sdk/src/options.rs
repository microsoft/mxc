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
    /// As [`Pipes`](Self::Pipes), but stdout and stderr share one pipe so
    /// interleaved output keeps its order; `take_stderr` returns `None`.
    /// Supported by the ProcessContainer backend only.
    MergedPipes,
    /// ProcessContainer only: connected, overlapped named-pipe servers for the
    /// caller and synchronous standard handles for the child. Call
    /// [`MxcProcess::take_native_stdio`](crate::v1::MxcProcess::take_native_stdio)
    /// before waiting. Individual streams and stream closers are unavailable.
    #[cfg(windows)]
    OverlappedPipes,
}

impl From<SpawnStdio> for crate::mxc_common::sandbox_process::StdioMode {
    fn from(value: SpawnStdio) -> Self {
        match value {
            SpawnStdio::Pipes => Self::Pipes,
            SpawnStdio::Inherit => Self::Inherit,
            SpawnStdio::MergedPipes => Self::MergedPipes,
            #[cfg(windows)]
            SpawnStdio::OverlappedPipes => Self::OverlappedPipes,
        }
    }
}

/// Invocation controls for spawn_with_extended_options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpawnExtendedOptions {
    /// Per-invocation telemetry opt-in, subject to consent and policy.
    pub telemetry: Option<TelemetryConfig>,
    pub stdio: SpawnStdio,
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
