# Rust V1 operation signatures

> **Audience:** MXC consumers

Public entrypoint: `mxc_sdk::v1`. [Types](types.md) | [Overview](README.md)

Signatures describe the typed consumer API and omit implementation bodies.
Callers do not supply JSON or a schema version.
The separate [V1.Dev exact-JSON API](https://github.com/microsoft/mxc/blob/main/docs/api-reference/rust/v1/dev.md)
accepts caller-authored requests
for create-and-run execution and container lifecycle operations.
Attached execution in an existing container is not exposed by the V1 SDK.

## Choosing a launch operation

| Output | Create and run a container | Run in an existing container | Result |
|---|---|---|---|
| Capture stdout and stderr | `v1::run`, `v1::run_with_procfs_policy` | `v1::container::run_in_container` | `ExecutionResult` |
| Live standard pipes | `v1::spawn`, `v1::spawn_with_procfs_policy` | `v1::container::spawn_in_container` | `MxcProcess` |
| Live stdout and stderr in one pipe (ProcessContainer) | `v1::spawn_with_extended_options` with `SpawnStdio::MergedPipes` | — | `MxcProcess` |
| Interactive terminal | `v1::spawn_with_pty`, `v1::spawn_with_pty_and_procfs_policy` | `v1::container::spawn_in_container_with_pty` | `MxcPtyProcess` |
| The caller's own stdin, stdout, and stderr | `v1::spawn_with_extended_options` with `SpawnStdio::Inherit` | — | `MxcProcess` |

Creation takes `ContainerRequest` and operation options. Existing-container
execution takes the `ContainerId` returned by provision, `ExecutionRequest`,
and operation options. Create-and-run PTY support covers IsolationSession, Bubblewrap,
LXC, and Seatbelt direct execution. Existing-container PTY support remains
IsolationSession-only. Seatbelt PTY rejects `guiAccess`. A PTY gives the
caller explicit input, output, resize, and process ownership instead of
attaching the workload to the host process's global console streams.

Read the terminal output concurrently rather than only after `wait`. On macOS
a workload cannot exit while its terminal output is still unread, so a caller
that waits first without reading can block indefinitely.

`spawn_with_extended_options` takes extensible options. Its default
`SpawnStdio::Pipes` behaves exactly like `spawn`. `SpawnStdio::Inherit`
attaches the workload to whatever the calling process's stdin, stdout, and
stderr already are, such as a console, pseudo-console, or pipes the caller set
up. MXC allocates no pipes or PTY, so the caller keeps ownership of its
terminal handling. Inherit is supported by ProcessContainer, Bubblewrap, and
Seatbelt.

`SpawnStdio::MergedPipes` creates a writable stdin and one shared stdout/stderr
pipe on ProcessContainer. Read the combined output from `take_stdout()`;
`take_stderr()` returns `None`. Writes to the shared pipe retain their order;
MXC cannot remove buffering performed by the workload itself. Other backends
return `ErrorCode::UnsupportedContainment` before creating a container.

## Discovery and validation

| Operation | Use it to |
|---|---|
| `platform_support` | Check whether the SDK can launch on this host and which backends it supports. |
| `available_backends` | Discover native host-available backends, capabilities, tiers, and warnings. Availability is advisory; not every reported backend has a V1 creation API. |
| `probe` (Windows) | Evaluate an optional ProcessContainer request, including the isolation tier and request-specific compatibility diagnostics, without creating a container. |
| `container::validate_*` | Perform native dry-run validation for a typed lifecycle operation without provisioning, starting, executing, stopping, or deprovisioning a container. |

Validation checks request structure, policy, and backend support. It returns
`ValidationResult` with warnings, not execution output, and does not guarantee
that a later operation will succeed on a changed host.

## `mxc_sdk::v1::available_backends`

Probe the host and return only the backends it can currently run.
Availability is advisory; a later launch can fail if the host or runtime
changes. On Windows x64, MicroVM requires the `microvm` feature, a bundle
manifest and agent library, and an active hypervisor.

```rust
pub fn available_backends() -> Vec<AvailableBackend>;
```


## `mxc_sdk::v1::policy::filesystem::available_tools_policy`

Discover tool and SDK directories from environment (defaults to the process environment) as read-only policy paths.

On Windows, finding `pwsh.exe` on `PATH` also grants read-write access to the
PSReadLine history directory under the supplied `USERPROFILE`. It does not
implicitly grant read access to a drive root.

For PowerShell startup failures, see
[troubleshooting](https://github.com/microsoft/mxc/blob/main/docs/troubleshooting.md#powershell-startup).

```rust
pub fn available_tools_policy(environment: Option<&[(String, String)]>, options: ToolsPolicyOptions) -> FilesystemPolicyResult;
```


## `mxc_sdk::v1::container::deprovision_container`

Deprovision an existing container.

```rust
pub fn deprovision_container(
container_id: &ContainerId,
options: DeprovisionOptions,
) -> Result<LifecycleResult, Error>;
```


## `mxc_sdk::v1::container::provision_container`

Provision a container from typed Rust policy.

```rust
pub fn provision_container(
request: ProvisionRequest,
options: ProvisionOptions,
) -> Result<ProvisionResult, Error>;
```


## `mxc_sdk::v1::container::spawn_in_container_with_pty`

Spawn a workload in an existing container with a caller-controlled PTY.

```rust
pub fn spawn_in_container_with_pty(
container_id: &ContainerId,
request: ExecutionRequest,
options: SpawnInContainerWithPtyOptions,
) -> Result<MxcPtyProcess, Error>;
```


## `mxc_sdk::v1::container::start_container`

Start an existing container.

```rust
pub fn start_container(container_id: &ContainerId, options: StartOptions) -> Result<LifecycleResult, Error>;
```


## `mxc_sdk::v1::container::stop_container`

Stop an existing container.

```rust
pub fn stop_container(container_id: &ContainerId, options: StopOptions) -> Result<LifecycleResult, Error>;
```


## `mxc_sdk::v1::container::validate_deprovision`

Validate a deprovision request without changing the container.

```rust
pub fn validate_deprovision(
container_id: &ContainerId,
options: DeprovisionOptions,
) -> Result<ValidationResult, Error>;
```


## `mxc_sdk::v1::container::validate_process`

Validate an execution request without running a workload.

```rust
pub fn validate_process(
container_id: &ContainerId,
request: ExecutionRequest,
options: SpawnInContainerOptions,
) -> Result<ValidationResult, Error>;
```


## `mxc_sdk::v1::container::validate_provision`

Validate a provision request without creating a container.

```rust
pub fn validate_provision(
request: ProvisionRequest,
options: ProvisionOptions,
) -> Result<ValidationResult, Error>;
```


## `mxc_sdk::v1::container::validate_start`

Validate a start request without starting the container.

```rust
pub fn validate_start(
container_id: &ContainerId,
options: StartOptions,
) -> Result<ValidationResult, Error>;
```


## `mxc_sdk::v1::container::validate_stop`

Validate a stop request without stopping the container.

```rust
pub fn validate_stop(
container_id: &ContainerId,
options: StopOptions,
) -> Result<ValidationResult, Error>;
```


## `mxc_sdk::v1::platform_support`

Detect MXC support on the current host.

On Windows, ProcessContainer requires native PSEC support. Other supported
backends are detected independently; the host is unsupported when none are available.
MicroVM is reported when available, but execution requires the development
JSON API; typed V1 requests cannot select it. Availability is advisory.

For what IsolationSession availability depends on, see
[IsolationSession availability](https://github.com/microsoft/mxc/blob/main/docs/backends/isolation-session/availability.md).

```rust
pub fn platform_support() -> PlatformSupport;
```


## `mxc_sdk::v1::probe`

Probe an optional ProcessContainer request without creating a container.

```rust
pub fn probe(request: Option<&ContainerRequest>) -> Result<crate::ProbeOutput, Error>;
```


## `mxc_sdk::v1::run`

Run a [ContainerRequest] to completion and capture its output. This entrypoint
preserves the historical backend procfs default; new callers targeting Linux
Process or Bubblewrap should use [`run_with_procfs_policy`](#mxc_sdkv1run_with_procfs_policy)
with `ProcfsPolicy::default()`.

```rust
pub fn run(request: ContainerRequest, options: RunOptions) -> Result<ExecutionResult, Error>;
```


## `mxc_sdk::v1::run_with_procfs_policy`

Run a [ContainerRequest] to completion with an explicit Linux Bubblewrap
[ProcfsPolicy](types.md#mxc_sdkv1procfspolicy).

This API is **Rust-only** (not part of the versioned JSON contract or Node/.NET
SDKs). `ProcfsPolicy::default()` is `Omit`, which skips mounting `/proc` while
retaining the private PID namespace. Explicit `ProcfsPolicy::Omit` and
`ProcfsPolicy::Mount` selections fail with `ErrorCode::PolicyValidation`
outside Linux `Containment::Process` or `Containment::Bubblewrap`; only
`ProcfsPolicy::LegacyBackendDefault` proceeds on other hosts/backends.

```rust
pub fn run_with_procfs_policy(
request: ContainerRequest,
procfs_policy: ProcfsPolicy,
options: RunOptions,
) -> Result<ExecutionResult, Error>;
```

Migration example:

```rust
use mxc_sdk::v1::{run_with_procfs_policy, ContainerRequest, Containment, ProcfsPolicy, RunOptions};

let mut request = ContainerRequest::new("test ! -e /proc");
request.containment = Containment::Bubblewrap;
let result = run_with_procfs_policy(request, ProcfsPolicy::default(), RunOptions::default())?;
```


## `mxc_sdk::v1::container::run_in_container`

Run a workload in an existing container to completion and capture output.

```rust
pub fn run_in_container(
container_id: &ContainerId,
request: ExecutionRequest,
options: RunInContainerOptions,
) -> Result<ExecutionResult, Error>;
```


## `mxc_sdk::v1::spawn`

Spawn a [ContainerRequest] and return its live process. On WSLC,
`MxcProcess::take_stdin` returns a writable stdin. Close or drop it to give the
workload end-of-file. Waiting closes an untaken stdin.

This entrypoint preserves the historical backend procfs default; new callers
targeting Linux Process or Bubblewrap should use
[`spawn_with_procfs_policy`](#mxc_sdkv1spawn_with_procfs_policy) with
`ProcfsPolicy::default()`.

```rust
pub fn spawn(request: ContainerRequest, options: SpawnOptions) -> Result<MxcProcess, Error>;
```


## `mxc_sdk::v1::spawn_with_procfs_policy`

Spawn a [ContainerRequest] with an explicit Linux Bubblewrap
[ProcfsPolicy](types.md#mxc_sdkv1procfspolicy).

This API is **Rust-only**. `ProcfsPolicy::default()` is `Omit` while retaining
the private PID namespace. Explicit `Omit` and `Mount` selections fail with
`ErrorCode::PolicyValidation` outside Linux `Containment::Process` or
`Containment::Bubblewrap`; use `ProcfsPolicy::LegacyBackendDefault` to preserve
historical backend behavior.

```rust
pub fn spawn_with_procfs_policy(
request: ContainerRequest,
procfs_policy: ProcfsPolicy,
options: SpawnOptions,
) -> Result<MxcProcess, Error>;
```


## `mxc_sdk::v1::container::spawn_in_container`

Spawn a workload in an existing container and return its live process. On WSLC,
`MxcProcess::take_stdin` returns a writable stdin. Close or drop it to give the
workload end-of-file. Waiting closes an untaken stdin. Killing a WSLC process
that is still running, or reaching its timeout, deletes its container about a
minute later, because MXC does not signal a WSLC process that has stdin.

```rust
pub fn spawn_in_container(
container_id: &ContainerId,
request: ExecutionRequest,
options: SpawnInContainerOptions,
) -> Result<MxcProcess, Error>;
```


## `mxc_sdk::v1::spawn_with_pty`

Spawn a [ContainerRequest] attached to a caller-controlled PTY. This entrypoint
preserves the historical backend procfs default; new callers targeting Linux
Process or Bubblewrap can choose explicitly with
[`spawn_with_pty_and_procfs_policy`](#mxc_sdkv1spawn_with_pty_and_procfs_policy).

```rust
pub fn spawn_with_pty(
request: ContainerRequest,
options: SpawnWithPtyOptions,
) -> Result<MxcPtyProcess, Error>;
```


## `mxc_sdk::v1::spawn_with_pty_and_procfs_policy`

Spawn a [ContainerRequest] on a caller-controlled PTY with an explicit Linux
Bubblewrap [ProcfsPolicy](types.md#mxc_sdkv1procfspolicy).

This API is **Rust-only**. Explicit `Omit` and `Mount` selections fail with
`ErrorCode::PolicyValidation` outside Linux `Containment::Process` or
`Containment::Bubblewrap`; use `ProcfsPolicy::LegacyBackendDefault` to preserve
historical backend behavior.

```rust
pub fn spawn_with_pty_and_procfs_policy(
request: ContainerRequest,
procfs_policy: ProcfsPolicy,
options: SpawnWithPtyOptions,
) -> Result<MxcPtyProcess, Error>;
```


## `mxc_sdk::v1::spawn_with_extended_options`

Spawn a [ContainerRequest] with stdio and other controls chosen in `SpawnExtendedOptions`.

With `SpawnStdio::Inherit` the returned `MxcProcess` has no streams to take;
use it to wait for or kill the process. Backends other than ProcessContainer,
Bubblewrap, and Seatbelt reject `Inherit` with `ErrorCode::UnsupportedContainment`.

With `SpawnStdio::MergedPipes`, ProcessContainer connects both output handles
to one pipe returned by `take_stdout()`, and `take_stderr()` returns `None`.
Stdin and process ownership are unchanged. Other backends reject the mode with
`ErrorCode::UnsupportedContainment` before creating a container.

```rust
pub fn spawn_with_extended_options(
request: ContainerRequest,
options: SpawnExtendedOptions,
) -> Result<MxcProcess, Error>;
```


## `mxc_sdk::v1::telemetry::get_consent`

Return effective optional-telemetry consent. This state and consent-management
operations do not control Required collection for supported contracts.
See [Telemetry](../../../telemetry.md).

```rust
pub fn get_consent() -> ConsentState;
```


## `mxc_sdk::v1::telemetry::get_consent_status`

Read stored and effective consent.

```rust
pub fn get_consent_status() -> ConsentStatus;
```


## `mxc_sdk::v1::telemetry::get_policy`

Read the administrative telemetry policy.

```rust
pub fn get_policy() -> PolicyState;
```


## `mxc_sdk::v1::telemetry::is_blocked_by_policy`

Whether an administrator has blocked telemetry on this machine.

```rust
pub fn is_blocked_by_policy() -> bool;
```


## `mxc_sdk::v1::telemetry::needs_consent_prompt`

Whether a host should show the first-run consent prompt.

```rust
pub fn needs_consent_prompt() -> bool;
```


## `mxc_sdk::v1::telemetry::request_consent`

Invoke a host presenter and persist its decision.

```rust
pub fn request_consent<F>(
locale: Option<&str>,
presenter: F,
) -> Result<ConsentActionOutcome, ConsentError>
where
F: FnOnce(&ConsentPrompt) -> Result<ConsentDecision, String>;
```


## `mxc_sdk::v1::telemetry::request_consent_async`

Asynchronous counterpart to [request_consent].

```rust
pub async fn request_consent_async<F, Fut>(
locale: Option<&str>,
presenter: F,
) -> Result<ConsentActionOutcome, ConsentError>
where
F: FnOnce(ConsentPrompt) -> Fut,
Fut: std::future::Future<Output = Result<ConsentDecision, String>>;
```


## `mxc_sdk::v1::telemetry::withdraw_consent`

Idempotently withdraw telemetry consent.

```rust
pub fn withdraw_consent() -> Result<ConsentActionOutcome, ConsentError>;
```


## `mxc_sdk::v1::policy::filesystem::temporary_files_policy`

Read-write policy for the host temporary directory.

```rust
pub fn temporary_files_policy(environment: Option<&[(String, String)]>) -> FilesystemPolicyResult;
```


## `mxc_sdk::v1::policy::filesystem::user_profile_policy`

Read-only policy for standard user-profile application data locations.

```rust
pub fn user_profile_policy(environment: Option<&[(String, String)]>) -> FilesystemPolicyResult;
```
