# .NET V1 operation signatures

> **Audience:** MXC consumers

Public entrypoint: `Microsoft.Mxc.Sdk.V1`. [Types](types.md) | [Overview](README.md)

Signatures describe the typed consumer API and omit implementation bodies.
Execution operations take typed requests; callers do not select a schema version.
The diagnostics reader accepts verbose capture artifact JSON separately.

## `Microsoft.Mxc.Sdk.V1.MxcDiagnostics` - ParseVerboseLoggingDocument

```csharp
public static VerboseLoggingDocument ParseVerboseLoggingDocument(string json);
```

Synchronously parse a complete verbose artifact of version 3, 4, 5, or 6
through the matching native library into [immutable diagnostics](types.md#capture-diagnostics).
Unsupported versions, fields, vocabulary, malformed JSON, trailing data,
literal NUL, and invalid Unicode throw `MxcException` with
`ErrorCode.MalformedRequest`. Null input throws `ArgumentNullException`.
An unavailable or incompatible native library or invalid native result produces
`ErrorCode.BackendError`. Results retain exact `ulong` counts and need no
disposal. Parsing performs no file I/O, backend probing, capture, or redaction
and does not require a capture-capable host. Enum use does not load native code.
Malformed-input messages contain only a fixed category and numeric location
when available, use printable ASCII, and are at most 512 UTF-8 bytes.
Input field names, values, and parser error text are not copied into messages,
details, or inner exceptions.

## Choosing a launch operation

| Output | Create and run a container (`MxcContainer`) | Run in an existing container (`MxcLifecycle`) | Result |
|---|---|---|---|
| Capture stdout and stderr | `Run` / `RunAsync` | `RunInContainer` / `RunInContainerAsync` | `ExecutionResult` |
| Live standard pipes | `Spawn` / `SpawnAsync` | `SpawnInContainer` / `SpawnInContainerAsync` | `MxcProcess` |
| Combined stdout/stderr pipe (ProcessContainer) | `SpawnWithExtendedOptions` with `SpawnStdio.MergedPipes` | — | `MxcProcess` |
| Interactive terminal | `SpawnWithPty` | `SpawnInContainerWithPty` | `MxcPtyProcess` |
| The caller's own standard input, output, and error | `SpawnWithExtendedOptions` with `SpawnStdio.Inherit` | — | `MxcProcess` |

Creation takes `ContainerRequest` and operation options. Existing-container
execution takes the `ContainerId` returned by provision, `ExecutionRequest`,
and operation options. Create-and-run PTY support covers IsolationSession, Bubblewrap,
LXC, and Seatbelt direct execution. Existing-container PTY support remains
IsolationSession-only. Seatbelt PTY rejects `guiAccess`. Terminal handles
give the caller explicit input, output, resize, and process ownership; there
is no separate public attached-console launch API.
`SpawnWithExtendedOptions` takes extensible options; its default
`SpawnStdio.Pipes` behaves like `Spawn`. `SpawnStdio.Inherit` instead attaches
the workload to whatever the calling process's standard streams already are,
such as a console, pseudo-console, or pipes the caller set up; it supports
ProcessContainer, Bubblewrap, and Seatbelt. Typed V1 does not accept
["MXC request JSON"](https://github.com/microsoft/mxc/blob/main/docs/schema.md#mxc-request-json); the
[V1.Dev exact-JSON API](https://github.com/microsoft/mxc/blob/main/docs/api-reference/dotnet/v1/dev.md)
accepts caller-authored requests separately.

`SpawnStdio.MergedPipes` is ProcessContainer-only. Both output streams share
one pipe read through `StandardOutput`; `StandardError` is null. Pipe writes
retain their order, but MXC cannot remove buffering performed by the workload.
Stdin and process ownership are unchanged.

Captured existing-container execution closes its output readers on timeout
and returns the text collected so far with `TimedOut = true`.

Read the terminal output concurrently rather than only after waiting. On macOS
a workload cannot exit while its terminal output is still unread, so a caller
that waits first without reading can block indefinitely.

## Discovery and validation

| Operation | Use it to |
|---|---|
| `MxcPlatform.GetPlatformSupport` | Check whether the SDK can launch on this host and which backends it supports. |
| `MxcPlatform.GetAvailableBackends` | Discover native host-available backends, capabilities, tiers, and warnings. Availability is advisory; not every reported backend has a V1 creation API. |
| `MxcContainer.Probe` (Windows) | Evaluate an optional ProcessContainer request, including the isolation tier and request-specific compatibility diagnostics, without creating a container. |
| `MxcLifecycle.Validate*` | Perform native dry-run validation for a typed lifecycle operation without provisioning, starting, executing, stopping, or deprovisioning a container. |

Validation returns `ValidationResult` with warnings, not execution output.
It does not guarantee that a later operation will succeed on a changed host.

## `Microsoft.Mxc.Sdk.V1.ContainerId` — operator_declaration

Equality operator.

```csharp
public static bool operator ==(ContainerId left, ContainerId right);
```


## `Microsoft.Mxc.Sdk.V1.ContainerId` — operator_declaration

Inequality operator.

```csharp
public static bool operator !=(ContainerId left, ContainerId right);
```


## `Microsoft.Mxc.Sdk.V1.Policy.Filesystem` — GetAvailableToolsPolicy

Discover existing tool and SDK directories from PATH and well-known environment variables.

```csharp
public static FilesystemPolicyResult GetAvailableToolsPolicy(
    IReadOnlyDictionary<string, string?>? environment = null);
```


## `Microsoft.Mxc.Sdk.V1.Policy.Filesystem` — GetUserProfilePolicy

Discover standard per-user application directories that should be granted read-only access.

```csharp
public static FilesystemPolicyResult GetUserProfilePolicy(
    IReadOnlyDictionary<string, string?>? environment = null);
```


## `Microsoft.Mxc.Sdk.V1.Policy.Filesystem` — GetTemporaryFilesPolicy

Discover the host temporary directory as a read-write policy fragment.

```csharp
public static FilesystemPolicyResult GetTemporaryFilesPolicy(
    IReadOnlyDictionary<string, string?>? environment = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcContainer` — Probe

Probe which Windows ProcessContainer tier can serve a request.

```csharp
public static ProbeOutput Probe(ContainerRequest? request = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcContainer` — Run

Run a container request to completion.

```csharp
public static ExecutionResult Run(ContainerRequest request, RunOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcContainer` — RunAsync

Run a complete request asynchronously and capture its output.

Cancellation stops awaiting the result, not native execution. Use the request
timeout to bound execution.

```csharp
public static Task<ExecutionResult> RunAsync(
    ContainerRequest request,
    RunOptions? options = null,
    CancellationToken cancellationToken = default);
```


## `Microsoft.Mxc.Sdk.V1.MxcContainer` — Spawn

Spawn a container request and return its live process handle. On WSLC,
`StandardInput` is writable. Dispose it to give the command end-of-file.
Waiting before taking it also gives the command end-of-file.

```csharp
public static MxcProcess Spawn(ContainerRequest request, SpawnOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcContainer` — SpawnAsync

Spawn a complete request asynchronously with live standard streams.

```csharp
public static Task<MxcProcess> SpawnAsync(
    ContainerRequest request,
    SpawnOptions? options = null,
    CancellationToken cancellationToken = default);
```


## `Microsoft.Mxc.Sdk.V1.MxcContainer` — SpawnWithPty

Spawn a complete request attached to an MXC-owned PTY.

```csharp
public static MxcPtyProcess SpawnWithPty(
    ContainerRequest request,
    SpawnWithPtyOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcContainer` — SpawnWithExtendedOptions

Spawn a complete request with stdio and other controls chosen in the options.
With `SpawnStdio.Inherit` the returned process has no streams to take, and
backends other than ProcessContainer, Bubblewrap, and Seatbelt throw
`MxcException` with `ErrorCode.UnsupportedContainment`.

With `SpawnStdio.MergedPipes`, ProcessContainer combines stdout and stderr in
`StandardOutput`; `StandardError` is null. Other backends reject the mode with
`ErrorCode.UnsupportedContainment` before creating a container. Undefined
stdio enum values throw `MxcException` with `ErrorCode.MalformedRequest`.

```csharp
public static MxcProcess SpawnWithExtendedOptions(
    ContainerRequest request,
    SpawnExtendedOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — ProvisionContainer

Provision a new container.

```csharp
public static ProvisionResult ProvisionContainer(
    ProvisionRequest request,
    ProvisionOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — ValidateProvision

Parse and validate a provision request without allocating a container.

```csharp
public static ValidationResult ValidateProvision(
    ProvisionRequest request,
    ProvisionOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — StartContainer

Start a provisioned container.

```csharp
public static LifecycleResult StartContainer(ContainerId id, StartOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — ValidateStart

Validate a start request without starting the container.

```csharp
public static ValidationResult ValidateStart(ContainerId id, StartOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — SpawnInContainer

Run a command in a started container and return live stdio streams. On WSLC,
`StandardInput` is writable. Dispose it to give the command end-of-file.
Waiting before taking it also gives the command end-of-file. Killing a WSLC
command that is still running, or reaching its timeout, deletes its container
about a minute later, because MXC does not signal a WSLC process that has
stdin.

```csharp
public static MxcProcess SpawnInContainer(
    ContainerId id,
    ExecutionRequest request,
    SpawnInContainerOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — SpawnInContainerAsync

Spawn a command asynchronously and return live stdio streams.

```csharp
public static Task<MxcProcess> SpawnInContainerAsync(
    ContainerId id,
    ExecutionRequest request,
    SpawnInContainerOptions? options = null,
    CancellationToken cancellationToken = default);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — SpawnInContainerWithPty

Run a command in a started container and attach it to a caller-resized PTY.

```csharp
public static MxcPtyProcess SpawnInContainerWithPty(
    ContainerId id,
    ExecutionRequest request,
    SpawnInContainerWithPtyOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — ValidateProcess

Validate an execution request without starting a process.

```csharp
public static ValidationResult ValidateProcess(
    ContainerId id,
    ExecutionRequest request,
    SpawnInContainerOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — RunInContainerAsync

Run an execution request to completion and capture its output.

```csharp
public static Task<ExecutionResult> RunInContainerAsync(
    ContainerId id,
    ExecutionRequest request,
    RunInContainerOptions? options = null,
    CancellationToken cancellationToken = default);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — RunInContainer

Run an ExecutionRequest synchronously and capture its output.

```csharp
public static ExecutionResult RunInContainer(
    ContainerId id,
    ExecutionRequest request,
    RunInContainerOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — StopContainer

Stop a running container.

```csharp
public static LifecycleResult StopContainer(ContainerId id, StopOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — ValidateStop

Validate a stop request without stopping the container.

```csharp
public static ValidationResult ValidateStop(ContainerId id, StopOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — DeprovisionContainer

Destroy a container and release its resources.

```csharp
public static LifecycleResult DeprovisionContainer(
    ContainerId id,
    DeprovisionOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcLifecycle` — ValidateDeprovision

Validate a deprovision request without destroying the container.

```csharp
public static ValidationResult ValidateDeprovision(
    ContainerId id,
    DeprovisionOptions? options = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcPlatform` — GetAvailableBackends

Probe every containment backend the current host can run.

```csharp
public static IReadOnlyList<AvailableBackend> GetAvailableBackends();
```


## `Microsoft.Mxc.Sdk.V1.MxcPlatform` — GetPlatformSupport

Probe whether the public SDK can launch containers on this host and which backends it can launch.

On Windows, ProcessContainer requires native PSEC support. Other supported
backends are detected independently; the host is unsupported when none are available.
MicroVM is reported when available, but execution requires the development
JSON API; typed V1 requests cannot select it. Availability is advisory.

For what IsolationSession availability depends on, see
[IsolationSession availability](https://github.com/microsoft/mxc/blob/main/docs/backends/isolation-session/availability.md).

```csharp
public static PlatformSupport GetPlatformSupport();
```


## `Microsoft.Mxc.Sdk.V1.MxcPtySize` — Default

The default 24-row by 80-column terminal.

```csharp
public static MxcPtySize Default { get; } = new(24, 80);
```


## `Microsoft.Mxc.Sdk.V1.MxcTelemetry` — GetConsent

Read effective optional-telemetry consent. This state and consent-management
operations do not control Required collection for supported contracts.
See [Telemetry](../../../telemetry.md).

```csharp
public static TelemetryConsentState GetConsent();
```


## `Microsoft.Mxc.Sdk.V1.MxcTelemetry` — NeedsConsentPrompt

Whether the host should show the first-run consent prompt.

```csharp
public static bool NeedsConsentPrompt();
```


## `Microsoft.Mxc.Sdk.V1.MxcTelemetry` — GetPolicy

Read the administrative telemetry policy.

```csharp
public static TelemetryPolicyState GetPolicy();
```


## `Microsoft.Mxc.Sdk.V1.MxcTelemetry` — RequestConsent

Request consent through a synchronous host presenter.

```csharp
public static TelemetryConsentOutcome RequestConsent(
    Func<TelemetryConsentPrompt, TelemetryConsentDecision> presenter,
    string? locale = null);
```


## `Microsoft.Mxc.Sdk.V1.MxcTelemetry` — RequestConsentAsync

Request consent through an asynchronous host presenter.

```csharp
public static Task<TelemetryConsentOutcome> RequestConsentAsync(
    Func<TelemetryConsentPrompt, ValueTask<TelemetryConsentDecision>> presenter,
    string? locale = null,
    CancellationToken cancellationToken = default);
```


## `Microsoft.Mxc.Sdk.V1.MxcTelemetry` — GetConsentStatus

Read stored/effective consent and the administrative ceiling.

```csharp
public static TelemetryConsentStatus GetConsentStatus();
```


## `Microsoft.Mxc.Sdk.V1.MxcTelemetry` — WithdrawConsent

Idempotently withdraw telemetry consent.

```csharp
public static TelemetryConsentOutcome WithdrawConsent();
```
