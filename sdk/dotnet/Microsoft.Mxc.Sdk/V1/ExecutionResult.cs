// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using Microsoft.Mxc.Sdk;
using Microsoft.Mxc.Sdk.V1;

namespace Microsoft.Mxc.Sdk.V1;

/// <summary>
/// The result of running a command to completion with <see cref="MxcContainer.Run"/>
/// or <see cref="MxcLifecycle.RunInContainer"/>.
/// </summary>
public sealed class ExecutionResult
{
    /// <summary>The process exit code (valid when <see cref="TimedOut"/> is false).</summary>
    public int ExitCode { get; init; }

    /// <summary>
    /// True when MXC reports a timeout. In an existing IsolationSession, termination
    /// targets only MXC's <c>cmd.exe</c> wrapper. The requested command and its
    /// children may continue running after the wrapper exits.
    /// </summary>
    public bool TimedOut { get; init; }

    /// <summary>Everything the contained process wrote to stdout.</summary>
    public string Stdout { get; init; } = string.Empty;

    /// <summary>Everything the contained process wrote to stderr.</summary>
    public string Stderr { get; init; } = string.Empty;

    /// <summary>Structured outputs produced by optional containment features.</summary>
    public ExecutionMetadata? OutputMetadata { get; init; }

    /// <summary>
    /// Security warnings raised during the run, empty when there were none.
    /// </summary>
    /// <remarks>
    /// A policy that relaxes containment raises one — notably
    /// <c>permissiveLearningMode</c>, which disables deny-by-default. These are
    /// never written to the host's stderr, so inspecting this is the only way to
    /// see them.
    /// </remarks>
    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();
}
