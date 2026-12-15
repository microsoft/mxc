# Microsoft.Mxc.Sdk

> **Audience:** MXC consumers

`Microsoft.Mxc.Sdk` provides .NET APIs for authoring and executing MXC
container requests through the in-process native `mxc_ffi` library. The
versioned public API is in `Microsoft.Mxc.Sdk.V1`. All request and policy types
in this API use the SDK-selected contract version; callers do not select
that version. See the [consumer glossary](https://github.com/microsoft/mxc/blob/main/docs/glossary.md) for terminology.

Use [Microsoft.Mxc.Sdk.V1.Dev](https://github.com/microsoft/mxc/blob/main/docs/api-reference/dotnet/v1/dev.md)
for MXC request JSON with a caller-declared contract version and separate
experimental backend authorization.
W365 Dev JSON execution uses the native runtime and output-drain deadline,
without a second SDK timeout that interrupts service completion.

## Requirements

The SDK targets `net8.0` and `net10.0`. Applications targeting .NET 8 or .NET 9
use the .NET 8 assembly; applications targeting .NET 10 use the .NET 10 assembly.
The behavioral tests and Native AOT smoke test validate both .NET 8 and
.NET 10. Samples and the console driver target .NET 10.

Building from source requires the .NET 10 SDK and the Rust toolchain selected
by `src/rust-toolchain.toml`. The repository's `global.json` selects the latest
installed stable .NET 10.0 SDK feature band. Framework-dependent applications
require the runtime for their application target; self-contained applications
include their runtime.
Backend-specific operating-system requirements still apply.

## MicroVM JSON requests

On Windows x64 with Windows Hypervisor Platform enabled, install the optional
`Microsoft.Mxc.Sdk.Nvx.Runtime` package at the same version as the SDK. Then:

```csharp
using Microsoft.Mxc.Sdk.V1.Dev;

var result = await MxcContainer.RunJsonAsync(
    """{"version":"1.1.0-alpha","containment":"microvm","microvm":{"image":"mcr.microsoft.com/azurelinux/base/core:3.0"},"process":{"commandLine":"echo hello","timeout":30000}}""",
    new JsonOptions { Experimental = true });
Console.WriteLine(result.Stdout);
```

For MicroVM execution in an existing container, the .NET `V1.Dev.MxcLifecycle`
captured-execution methods buffer output in the calling process without enforcing
the 64 MiB combined output limit. Large output can exhaust process memory. See
the [V1.Dev reference](https://github.com/microsoft/mxc/blob/main/docs/api-reference/dotnet/v1/dev.md)
for an alternative using live streams.

## Run to completion

```csharp
using Microsoft.Mxc.Sdk.V1;

var request = new ContainerRequest("cmd /c echo hello")
{
    Filesystem = new FilesystemPolicy
    {
        ReadwritePaths = { @"C:\work" },
    },
    TimeoutMs = 30_000,
};

ExecutionResult output = await MxcContainer.RunAsync(request);
Console.WriteLine($"exit={output.ExitCode} stdout={output.Stdout}");
```

Use `MxcContainer.Run` / `RunAsync` for captured output.
Cancelling `RunAsync` stops awaiting the result; native execution continues
until completion or the request timeout.

## Read capture diagnostics

Read the verbose sibling of a successful capture's actual `OutputPath`
(`denials.<run-id>.json` -> `denials.<run-id>.verbose.json`), then parse it:

```csharp
using Microsoft.Mxc.Sdk.V1;

var json = File.ReadAllText("denials.example.verbose.json");
var document = MxcDiagnostics.ParseVerboseLoggingDocument(json);
foreach (var group in document.Signatures)
{
    if (group.Signature.Reason == VerboseLoggingOutcomeReason.SchemaUnavailable)
        Console.WriteLine($"Schema unavailable: {group.Count} occurrences");
}
```

The synchronous reader supports artifact versions 3-6, preserves `ulong`
counts and optional fields, and returns immutable SDK-owned objects. It uses
the matching native library but needs no backend or capture support on the
current host. Enum values can be used without loading that library.
Unsupported versions, fields, and vocabulary throw `MxcException` with
`ErrorCode.MalformedRequest`; missing or incompatible native libraries produce
`ErrorCode.BackendError`. Null input throws `ArgumentNullException`.
Parsing performs no file I/O, probing, or redaction. See the
[diagnostics types](https://github.com/microsoft/mxc/blob/main/docs/api-reference/dotnet/v1/types.md#capture-diagnostics)
and [capture guide](https://github.com/microsoft/mxc/blob/main/docs/learning-mode.md#verbose-logging-event-signatures).

## Spawn with streaming output

```csharp
using Microsoft.Mxc.Sdk.V1;

using var process = await MxcContainer.SpawnAsync(
    new ContainerRequest("cmd /c echo hello from container") { TimeoutMs = 30_000 });
Task stdout = process.StandardOutput is { } output
    ? output.CopyToAsync(Console.OpenStandardOutput()) : Task.CompletedTask;
Task stderr = process.StandardError is { } error
    ? error.CopyToAsync(Console.OpenStandardError()) : Task.CompletedTask;
WaitResult result = await process.WaitAsync();
await Task.WhenAll(stdout, stderr);
Console.WriteLine($"exit={result.ExitCode}");
```

`Spawn` / `SpawnAsync` return a live `MxcProcess` with separate stdin, stdout,
and stderr streams, plus wait, termination, and disposal operations. On WSLC,
`StandardInput` is writable; dispose it to give the command end-of-file.
Waiting before taking it also gives the command end-of-file. `Run` / `RunAsync`
give a WSLC command end-of-file. Shared filesystem, network, and UI restrictions
are authored directly on `ContainerRequest`, alongside the selected backend
configuration. The SDK selects the contract version; `ContainerRequest` does
not accept a caller-selected schema version.

`UiPolicy.Disable` defaults to `true`; clipboard and input-injection
permissions are authored separately.

`ContainerRequest.Containment` accepts the SDK-defined `Containment` choices. Select an
SDK-owned nested choice such as `Containment.Process` (the default),
`Containment.ProcessContainer`, or `Containment.Wslc`. Backend semantics are
validated by the native engine.

Creation methods accept their own `RunOptions`, `SpawnOptions`,
`SpawnWithPtyOptions`, or `SpawnExtendedOptions` after the request.
Set `SpawnWithPtyOptions.Size` to
choose initial dimensions; it defaults to 24 rows by 80 columns. Async cancellation
tokens come last.

## Spawn with a caller-controlled terminal

PTY execution supports IsolationSession on Windows with the native
`isolation_session` feature enabled, Bubblewrap and LXC on Linux, and Seatbelt
direct execution on macOS. IsolationSession requires explicit unrestricted
networking because it cannot enforce network restrictions.

```csharp
using System.Text;
using Microsoft.Mxc.Sdk.V1;

using var terminal = MxcContainer.SpawnWithPty(
    new ContainerRequest("cmd.exe")
    {
        Containment = new Containment.IsolationSession(),
        Network = new NetworkPolicy
        {
            Egress = new NetworkEgressPolicy { Default = NetworkAction.Allow },
            Ingress = new NetworkIngressPolicy
            {
                Default = NetworkAction.Allow,
                HostLoopback = NetworkAction.Allow,
            },
        },
        TimeoutMs = 30_000,
    },
    new SpawnWithPtyOptions { Size = new MxcPtySize(24, 80) });
Task output = terminal.Output.CopyToAsync(Console.OpenStandardOutput());
await terminal.Input.WriteAsync(
    Encoding.UTF8.GetBytes("echo hello from terminal\r\nexit\r\n"));
terminal.Input.Dispose();
WaitResult result = await terminal.WaitAsync();
await output;
Console.WriteLine($"exit={result.ExitCode}");
```

`SpawnWithPty` returns an `MxcPtyProcess` with merged terminal output and
resizing support. Initial dimensions default to 24 rows by 80 columns.
PTY stderr is merged into `Output`. Closing `Input` requests terminal EOF in
canonical mode; raw-mode applications must use their own completion protocol.
Seatbelt rejects PTY mode with `guiAccess`.
Unsupported combinations are rejected before sandbox creation.

## Spawn with the caller's own console

`SpawnWithExtendedOptions` takes extensible options; its default
`SpawnStdio.Pipes` behaves like `Spawn`. With `SpawnStdio.Inherit` it attaches
the workload to the calling process's standard input, output, and error, such
as a console, pseudo-console, or pipes the caller already set up. MXC
allocates no pipes or PTY, and the returned `MxcProcess` has no streams to
take. ProcessContainer, Bubblewrap, and Seatbelt support inherited stdio.

```csharp
using Microsoft.Mxc.Sdk.V1;

using var process = MxcContainer.SpawnWithExtendedOptions(
    new ContainerRequest("cmd.exe /c echo hello") { TimeoutMs = 30_000 },
    new SpawnExtendedOptions { Stdio = SpawnStdio.Inherit });
WaitResult result = process.Wait();
```

## Spawn with merged output

On Windows ProcessContainer, `SpawnStdio.MergedPipes` combines stdout and
stderr into one pipe read through `StandardOutput`; `StandardError` is null.
Output follows the order of writes to the pipe, not application calls that
may buffer output. Stdin and process ownership are unchanged.
`WaitForExitWithOutputAsync` returns the combined bytes as stdout and an empty
stderr array. Other backends reject this mode before creating a container.

```csharp
using System.Text;
using Microsoft.Mxc.Sdk.V1;

using var process = MxcContainer.SpawnWithExtendedOptions(
    new ContainerRequest("cmd.exe /d /c \"echo out& echo err 1>&2\"") { TimeoutMs = 30_000 },
    new SpawnExtendedOptions { Stdio = SpawnStdio.MergedPipes });
var (result, output, _) = await process.WaitForExitWithOutputAsync();
Console.Write(Encoding.UTF8.GetString(output));
Console.WriteLine($"Exit code: {result.ExitCode}");
```

`Microsoft.Mxc.Sdk.V1.Dev.MxcContainer.SpawnWithExtendedOptionsJson` accepts
the same mode through `SpawnExtendedJsonOptions.Stdio`. Undefined stdio enum
values throw `MxcException` with `ErrorCode.MalformedRequest`.

## Lifecycle API

`ProvisionResult.Metadata` is an optional `ProvisionMetadata` value. For
IsolationSession, pattern-match `IsolationSessionProvisionMetadata` to read the
agent account and workspace details. WSLC returns no provision metadata. Native
metadata is converted to these SDK-defined types; callers do not parse native result JSON.

`MxcLifecycle` provides typed provision, start, exec, stop, and deprovision
operations. The provision result contains an opaque `ContainerId`; pass it to
subsequent operations rather than parsing it.

```csharp
using Microsoft.Mxc.Sdk.V1;

var provisioned = MxcLifecycle.ProvisionContainer(
    new IsolationSessionProvisionRequest(new NetworkPolicy
    {
        Egress = new NetworkEgressPolicy { Default = NetworkAction.Allow },
        Ingress = new NetworkIngressPolicy
        {
            Default = NetworkAction.Allow,
            HostLoopback = NetworkAction.Allow,
        },
    }));
ContainerId id = provisioned.ContainerId;

try
{
    MxcLifecycle.StartContainer(id);
    try
    {
        ExecutionResult output = await MxcLifecycle.RunInContainerAsync(
            id, new ExecutionRequest("echo hello from lifecycle") { TimeoutMs = 30_000 });
        Console.WriteLine(output.Stdout);
    }
    finally
    {
        MxcLifecycle.StopContainer(id);
    }
}
finally
{
    MxcLifecycle.DeprovisionContainer(id);
}
```

Use `SpawnInContainer` or `SpawnInContainerAsync` for live piped execution. On
WSLC, `StandardInput` is writable; dispose it to give the command end-of-file.
Waiting before taking it also gives the command end-of-file.
`RunInContainer` / `RunInContainerAsync` give a WSLC command end-of-file. The
asynchronous methods are convenience wrappers over native operations and support
cancellation. Backend and phase-specific policy requirements are described in the
[IsolationSession](https://github.com/microsoft/mxc/blob/main/docs/development/architecture/backends/isolation-session/state-aware-rust.md) and
[WSLC](https://github.com/microsoft/mxc/blob/main/docs/backends/wslc/wslc-state-aware.md) guides.

`MxcLifecycle.SpawnInContainerWithPty(id, request, options?)` starts an
IsolationSession exec with a caller-controlled terminal and returns an
`MxcPtyProcess`. Set `SpawnInContainerWithPtyOptions.Size` to choose initial
dimensions; it defaults to 24 rows by 80 columns.

`ExecutionRequest` supplies the command, working directory, environment, timeout,
telemetry, and runtime-only network settings to both `RunInContainer` and
`SpawnInContainer`. Existing-container network settings cannot change provision
policy:

```csharp
var request = new ExecutionRequest("echo hello")
{
    Network = new ProcessNetworkPolicy
    {
        RuntimeConfig = new NetworkRuntimeConfig
        {
            NetworkProxy = "http://proxy.example:8080",
        },
    },
};
```

Provisioning uses the same `FilesystemPolicy` and `NetworkPolicy` authoring
types as container creation; the selected backend determines what it enforces.

Provisioning takes an SDK-owned `ProvisionRequest` followed by optional
`ProvisionOptions`. Start, stop, and deprovision use `StartOptions`,
`StopOptions`, and `DeprovisionOptions`. Existing-container execution takes
the identity, `ExecutionRequest`, and its own `SpawnInContainerOptions`,
`RunInContainerOptions`, or `SpawnInContainerWithPtyOptions`; PTY initial
dimensions are on that options object. Invocation
telemetry overrides request telemetry when supplied.

`ValidateProvision`, `ValidateStart`, `ValidateStop`, `ValidateDeprovision`,
and `ValidateProcess` perform native dry-run validation and return
`ValidationResult` with policy and operational `Warnings`, not an execution
result. They accept the corresponding operation options.
Backend/platform discovery, errors, telemetry, and helpers are also in
`Microsoft.Mxc.Sdk.V1`; no public SDK types remain outside it.

## Public V1 types

| Purpose | .NET type |
| --- | --- |
| Creation workload and cross-backend restrictions | `ContainerRequest` |
| Persistent container identity | `ContainerId` |
| Persistent container provision input | `ProvisionRequest` |
| Existing-container workload | `ExecutionRequest` |
| Live process with standard pipes | `MxcProcess` |
| Live process with a terminal | `MxcPtyProcess` |
| Terminal dimensions | `MxcPtySize` |
| Captured execution | `ExecutionResult` |
| Terminal process outcome | `WaitResult` |

All types above are in `Microsoft.Mxc.Sdk.V1`. See the
[networking guide](https://github.com/microsoft/mxc/blob/main/docs/schema.md#directional-networking-supported-contracts);
for policy behavior and the
[SDK API reference](https://github.com/microsoft/mxc/blob/main/docs/api-reference/README.md)
for complete signatures and types.

## Errors, warnings, and discovery

Native failures are surfaced as `MxcException`; inspect `Code`, `Operation`,
`NativeCode`, `Remediation`, and optional `Details` when available. `Details`
is a `JsonElement` that remains valid after native cleanup. Security and
operational warnings are available on `ExecutionResult.Warnings` and
`MxcProcess.Warnings`.
Failures that occur after a process starts but before MXC can confirm its
terminal result retain those fields from `MxcContainer.Run`,
`MxcLifecycle.RunInContainer`, `MxcProcess.TryGetExitCode`, `Wait`, and
`WaitAsync`; they are not converted into an exit code. Repeated waits report
the same failure, while disposal still performs process cleanup.
`MxcPtyProcess` does not preserve these fields.
Provision returns identity, optional typed metadata, and `ProvisionResult.Warnings`.
Start, stop, and deprovision return `LifecycleResult.Warnings`. Omitted native
warnings become an empty array; malformed warnings fail explicitly. When
IsolationSession provision metadata is present, `AgentUserName`, `AgentUserSid`,
and `EphemeralWorkspacePath` are required non-null strings.

`MxcPlatform.GetPlatformSupport()` reports whether the SDK can launch a
sandbox on the current host. `MxcPlatform.GetAvailableBackends()` reports
host backend capabilities; availability is advisory and launch-time
validation still applies.

On Windows, ProcessContainer is reported only when native PSEC is available;
other backends are detected independently. Available MicroVM support is
reported for the development JSON APIs; typed V1 requests cannot select it.
`MxcContainer.Probe(request)` checks
request compatibility without creating a container. If native ProcessContainer
cannot serve the request, `Tier` is null and `Error` explains why; `Probes`
still contains host capability facts.

Creation telemetry is supplied through `Telemetry` on `RunOptions`,
`SpawnOptions`, `SpawnWithPtyOptions`, or `SpawnExtendedOptions`, not on
`ContainerRequest`. These
preferences remain accepted but do not control the four Required events.
On eligible Windows builds, all supported request contracts collect Required
events regardless of omission, `Enabled = false`, consent, or policy.
Consent-management APIs retain their stored-state behavior; they do not
disable Required collection. See [Telemetry](../../docs/telemetry.md).

Filesystem discovery helpers are on `Microsoft.Mxc.Sdk.V1.Policy.Filesystem`
and return `FilesystemPolicyResult` from the same namespace. They take an
optional `environment` dictionary; `null` snapshots the process environment
and an empty dictionary remains empty. `GetAvailableToolsPolicy` discovers
existing tool directories and excludes system-critical paths; it does not
inspect ACLs. `GetUserProfilePolicy` uses the supplied environment,
and `GetTemporaryFilesPolicy` returns existing temporary storage without creating
directories.

## Package and native library

The package includes the native runtime assets for supported platforms.
Applications do not need to launch an MXC executor process. The governed build
pipeline produces the publishable NuGet package; `build.bat` creates local
architecture-specific packages under `output\packages`.

For API details, see the
[SDK API reference](https://github.com/microsoft/mxc/blob/main/docs/api-reference/README.md).
Build and validation commands are in the
[pull request guide](https://github.com/microsoft/mxc/blob/main/docs/development/build-and-test/pull-requests.md).
