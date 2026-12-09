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
    /// True if the run hit its <see cref="ContainerRequest.TimeoutMs"/>.
    /// This does not confirm that the process tree exited. In an existing
    /// IsolationSession, termination targets only MXC's <c>cmd.exe</c> wrapper;
    /// the requested command and its children may keep running.
    /// </summary>
    public bool TimedOut { get; init; }
}
