// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace Microsoft.Mxc.Sdk.V1;

/// <summary>
/// The result of waiting for a contained process to finish.
/// </summary>
public readonly struct WaitResult
{
    /// <summary>The process exit code (valid when <see cref="TimedOut"/> is false).</summary>
    public int ExitCode { get; init; }

    /// <summary>
    /// True when MXC reports that the execution timed out. The timeout comes from
    /// <see cref="ContainerRequest.TimeoutMs"/> or <see cref="ExecutionRequest.TimeoutMs"/>.
    /// In an existing IsolationSession, termination targets only MXC's <c>cmd.exe</c>
    /// wrapper. The requested command and its children may continue running after
    /// the wrapper exits.
    /// </summary>
    public bool TimedOut { get; init; }
}
