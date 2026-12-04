# API proposal: Python SDK

> **Audience:** MXC developers

- **Issue:** [#1632](https://github.com/microsoft/mxc/issues/1632)
- **Feature design spec:** [README.md](README.md)
- **Status:** Proposed

## Caller scenario

See the [two scenarios](README.md#problem-and-scope). Python adds a new
language surface; Rust `mxc_sdk::v1`, .NET `Microsoft.Mxc.Sdk.V1`, and Node
`@microsoft/mxc-sdk/v1` retain their existing APIs and behavior.

```python
from mxc.v1 import ContainerRequest, FilesystemPolicy, run

result = run(ContainerRequest(
    command="python -m compileall /work",
    filesystem=FilesystemPolicy(readwrite_paths=["/work"]),
    timeout_ms=30_000,
))
print(result.exit_code, result.stdout)
```

```python
from mxc.v1 import (
    ExecutionRequest, WslcProvisionRequest, provision_container,
    start_container, spawn_in_container, stop_container, deprovision_container,
)

container = provision_container(WslcProvisionRequest(image="alpine:latest"))
try:
    start_container(container.container_id)
    with spawn_in_container(
        container.container_id, ExecutionRequest(command="echo hello")
    ) as process:
        # Drain stderr concurrently for commands that produce both outputs.
        print(process.standard_output.read())
        print(process.wait().exit_code)
finally:
    try:
        stop_container(container.container_id)
    finally:
        deprovision_container(container.container_id)
```

## Proposed signatures and types

All public functions, types, exceptions and helpers are exported through
`mxc.v1`, `mxc.v1.aio`, `mxc.v1.policy.filesystem`, or `mxc.v1.dev`.
The package root does not re-export unversioned APIs.

```python
@dataclass(frozen=True, kw_only=True)
class ContainerRequest:
    command: str
    containment: Containment = field(default_factory=Process)
    filesystem: FilesystemPolicy | None = None
    network: NetworkPolicy | None = None
    ui: UiPolicy | None = None
    timeout_ms: int | None = None
    container_name: str | None = None
    working_directory: str | None = None
    environment: Mapping[str, str] | None = None
    inherit_default_environment: bool | None = None

@dataclass(frozen=True, kw_only=True)
class RunOptions:
    telemetry: TelemetryConfig | None = None

@dataclass(frozen=True, kw_only=True)
class SpawnExtendedOptions:
    telemetry: TelemetryConfig | None = None
    stdio: Literal["pipes", "inherit", "merged_pipes"] = "pipes"

def run(request: ContainerRequest, options: RunOptions | None = None) -> ExecutionResult: ...
def spawn(request: ContainerRequest, options: SpawnOptions | None = None) -> MxcProcess: ...
def spawn_with_extended_options(
    request: ContainerRequest, options: SpawnExtendedOptions | None = None,
) -> MxcProcess: ...
def spawn_with_pty(
    request: ContainerRequest, options: SpawnWithPtyOptions | None = None,
) -> MxcPtyProcess: ...

def get_platform_support() -> PlatformSupport: ...
def get_available_backends() -> tuple[AvailableBackend, ...]: ...
def probe(request: ContainerRequest | None = None) -> ProbeOutput: ...
```

Containment is a union of SDK-owned dataclasses: `Process`,
`ProcessContainer`, `Bubblewrap`, `Lxc`, `Seatbelt`, `Wslc`,
`IsolationSession`. Their named configuration fields correspond to the existing
V1 SDK configuration, not arbitrary dictionaries. Policy dataclasses cover
filesystem paths, directional network rules/runtime proxy, and UI controls.

```python
class MxcProcess:
    standard_input: BinaryIO | None
    standard_output: BinaryIO | None
    standard_error: BinaryIO | None
    warnings: tuple[str, ...]
    output_metadata: ExecutionMetadata | None
    def wait(self) -> WaitResult: ...
    def try_wait(self) -> WaitResult | None: ...
    def kill(self) -> None: ...
    def close(self) -> None: ...
    def __enter__(self) -> MxcProcess: ...
    def __exit__(self, exc_type, exc, traceback) -> None: ...

class MxcPtyProcess(MxcProcess):
    def resize(self, rows: int, columns: int) -> None: ...

def provision_container(request: ProvisionRequest, options: ProvisionOptions | None = None) -> ProvisionResult: ...
def start_container(container_id: ContainerId, options: StartOptions | None = None) -> LifecycleResult: ...
def run_in_container(container_id: ContainerId, request: ExecutionRequest, options: RunInContainerOptions | None = None) -> ExecutionResult: ...
def spawn_in_container(container_id: ContainerId, request: ExecutionRequest, options: SpawnInContainerOptions | None = None) -> MxcProcess: ...
def spawn_in_container_with_pty(container_id: ContainerId, request: ExecutionRequest, options: SpawnInContainerWithPtyOptions | None = None) -> MxcPtyProcess: ...
def stop_container(container_id: ContainerId, options: StopOptions | None = None) -> LifecycleResult: ...
def deprovision_container(container_id: ContainerId, options: DeprovisionOptions | None = None) -> LifecycleResult: ...
```

Provide explicit `validate_provision`, `validate_start`, `validate_process`,
`validate_stop` and `validate_deprovision`, returning `ValidationResult`.
Operation options own telemetry and PTY dimensions, not backend policy.
`ContainerId` parses an opaque, nonempty backend-prefixed identifier;
`ProvisionResult` returns it with typed metadata and warnings.

`mxc.v1.aio` supplies awaitable equivalents of blocking operations and owning
async process/stream wrappers with `async with`, `read`, `write`, `wait`,
`kill`, and `close`. Native calls never block the event-loop thread.
Task cancellation follows the [ownership design](README.md#resource-ownership-and-failure-recovery).
No separate cancellation-token type is introduced.
Typed captures and existing-container captures retain cancellable process
handles. Dev create-and-run capture preserves native completion/capture-limit
behavior, so cancellation waits for native cleanup; callers use the request
timeout to bound it.

```python
# mxc.v1.dev
@dataclass(frozen=True, kw_only=True)
class JsonOptions:
    experimental: bool = False

def run_json(request_json: str, options: JsonOptions | None = None) -> ExecutionResult: ...
def spawn_json(request_json: str, options: JsonOptions | None = None) -> MxcProcess: ...
def prepare_policy_json(
    request_json: str, failures: PolicyFailures,
    options: PolicyPreparationOptions | None = None,
) -> PreparedPolicyRequest: ...
```

Dev also supplies the existing JSON lifecycle/validation/PTY operations and
policy-observation storage/merge helpers. JSON creation remains strict;
preparation returns candidate text and ordered changes without executing it.
Telemetry consent operations and filesystem policy helpers mirror the existing
versioned SDK surfaces; consent UI is supplied by the caller, not Python.

## Inputs, results, and SDK differences

- Python names use snake_case, immutable dataclasses, string enums, and binary
  live streams. Captured output is lossy UTF-8 text, matching Node/.NET.
  Python has no branded strings; `ContainerId` is an explicit value class.

- `None` represents an omitted optional field. Empty collections, `False`, and
  zero remain explicit. Fields whose contract admits JSON null use a separate
  presence representation where needed; none of the typed authoring policy
  fields gains a new nullable meaning.

- Durations are milliseconds and PTY dimensions are rows/columns. Preserve
  the existing defaults: no timeout, 24 by 80 PTY, and backend policy defaults.
  Dataclass constructors reject unknown fields. Adapters reject wrong runtime
  types and unsupported combinations rather than omitting them.

- `MxcError` exposes `code`, `message`, `operation`, `native_code`,
  `remediation`, and copied `details`. Unknown native statuses remain
  inspectable as backend errors with `ffi_status`. Result objects expose
  workload exit/timeout separately from native dispatch errors.
  A cancelled operation whose automatic rollback fails is chained to
  `MxcCleanupError`; its `recovery_result` preserves the returned resource
  or Dev response so the caller can retry cleanup with the allocated ID.

- No universal lifecycle context manager is added: persistent-container
  ownership remains explicit. Stream/process context managers release only
  execution resources, not independently provisioned containers.

- PTY/inherited-stdio differences are intentional and documented in the
  [backend support](README.md#execution-and-container-lifecycle-support).
  `merged_pipes` mirrors Rust/.NET and the native C ABI on ProcessContainer;
  Node V1 currently exposes only separate pipes and inherited streams.
  The merged output is read from `standard_output`, with no `standard_error`.

## Compatibility and request mapping

Existing callers in all three SDKs remain unchanged. V1 is an additive new
Python API. Published request schemas are immutable and are not modified.

| Python input | MXC request field |
| --- | --- |
| `command` | `process.commandLine` |
| `working_directory` | `process.cwd` |
| `environment` | `process.env` entries (`KEY=VALUE`) |
| `inherit_default_environment` | `process.inheritDefaultEnv` |
| `timeout_ms` | `process.timeout` |
| `container_name` | `containerId` |
| Filesystem/network/UI dataclasses | Existing V1 authoring adapter mappings |
| Runtime network proxy | `runtimeConfig.networkProxy` |
| Lifecycle identity | `sandboxId` on non-provision requests |
| Operation telemetry | `telemetry` |

All typed operations target the SDK-owned published contract. Exact target and
backend/phase envelopes follow the existing V1 adapters. Development JSON
operations preserve caller text rather than reparsing and serializing it.

## Validation and documentation

Follow the [functional plan](README.md#acceptance-criteria-and-validation-plan).
Add ABI declaration/layout checks, shared mapping fixtures, invalid runtime
input tests, native allocation ownership checks, concurrency/cancellation
regressions, installed-wheel consumers, and strict required-backend selections.

Update `sdk/python/README.md`, `docs/api-reference/python/v1/{README,api,types,dev}.md`,
the API index, versioning/build guidance, and example scripts. Include captured
execution, bidirectional streaming, asynchronous cancellation, PTY drain order,
and persistent-container cleanup examples. Describe finished supported
behavior and platform constraints, not implementation history.
