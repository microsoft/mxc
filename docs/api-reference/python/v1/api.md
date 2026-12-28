# Python V1 operation signatures

> **Audience:** MXC consumers

Public entrypoint: `mxc.v1`. [Overview](README.md) | [Types](types.md)

Requests precede operation options. Existing-container calls take the ID first.
Durations are milliseconds. Workload exits/timeouts are results; native failures
raise `MxcError`. Caller-owned handles require deterministic cleanup.

## Choosing a launch operation

| Output | Create and run | Existing container |
| --- | --- | --- |
| Captured text | `run` | `run_in_container` |
| Binary standard pipes | `spawn` | `spawn_in_container` |
| Combined output pipe (ProcessContainer) | `spawn_with_extended_options` with `stdio='merged_pipes'` | Not exposed |
| Interactive PTY | `spawn_with_pty` | `spawn_in_container_with_pty` |
| Caller OS standard streams | `spawn_with_extended_options` | Not exposed |

`merged_pipes` is ProcessContainer-only: stdin stays writable, `standard_output` carries both outputs, and `standard_error` is `None`.
Ordering follows pipe writes; workload buffering is unchanged. Other backends reject the mode before creating a container.

## `deprovision_container`

```python
def deprovision_container(container_id: ContainerId, options: DeprovisionOptions | None=None) -> LifecycleResult:
    ...
```

## `get_available_backends`

```python
def get_available_backends() -> tuple[AvailableBackend, ...]:
    ...
```

## `get_platform_support`

```python
def get_platform_support() -> PlatformSupport:
    ...
```

## `get_telemetry_consent_status`

```python
def get_telemetry_consent_status() -> TelemetryConsentStatus:
    ...
```

## `probe`

```python
def probe(request: ContainerRequest | None=None) -> ProbeOutput:
    ...
```

## `provision_container`

```python
def provision_container(request: ProvisionRequest, options: ProvisionOptions | None=None) -> ProvisionResult:
    ...
```

## `request_telemetry_consent`

```python
def request_telemetry_consent(presenter: TelemetryConsentPresenter, locale: str | None=None) -> TelemetryConsentOutcome:
    ...
```

## `run`

```python
def run(request: ContainerRequest, options: RunOptions | None=None) -> ExecutionResult:
    ...
```

## `run_in_container`

```python
def run_in_container(container_id: ContainerId, request: ExecutionRequest, options: RunInContainerOptions | None=None) -> ExecutionResult:
    ...
```

## `spawn`

```python
def spawn(request: ContainerRequest, options: SpawnOptions | None=None) -> MxcProcess:
    ...
```

## `spawn_in_container`

```python
def spawn_in_container(container_id: ContainerId, request: ExecutionRequest, options: SpawnInContainerOptions | None=None) -> MxcProcess:
    ...
```

## `spawn_in_container_with_pty`

```python
def spawn_in_container_with_pty(container_id: ContainerId, request: ExecutionRequest, options: SpawnInContainerWithPtyOptions | None=None) -> MxcPtyProcess:
    ...
```

## `spawn_with_extended_options`

```python
def spawn_with_extended_options(request: ContainerRequest, options: SpawnExtendedOptions | None=None) -> MxcProcess:
    ...
```

## `spawn_with_pty`

```python
def spawn_with_pty(request: ContainerRequest, options: SpawnWithPtyOptions | None=None) -> MxcPtyProcess:
    ...
```

## `start_container`

```python
def start_container(container_id: ContainerId, options: StartOptions | None=None) -> LifecycleResult:
    ...
```

## `stop_container`

```python
def stop_container(container_id: ContainerId, options: StopOptions | None=None) -> LifecycleResult:
    ...
```

## `validate_deprovision`

```python
def validate_deprovision(container_id: ContainerId, options: DeprovisionOptions | None=None) -> ValidationResult:
    ...
```

## `validate_process`

```python
def validate_process(container_id: ContainerId, request: ExecutionRequest, options: SpawnInContainerOptions | None=None) -> ValidationResult:
    ...
```

## `validate_provision`

```python
def validate_provision(request: ProvisionRequest, options: ProvisionOptions | None=None) -> ValidationResult:
    ...
```

## `validate_start`

```python
def validate_start(container_id: ContainerId, options: StartOptions | None=None) -> ValidationResult:
    ...
```

## `validate_stop`

```python
def validate_stop(container_id: ContainerId, options: StopOptions | None=None) -> ValidationResult:
    ...
```

## `withdraw_telemetry_consent`

```python
def withdraw_telemetry_consent() -> TelemetryConsentOutcome:
    ...
```

## `get_available_tools_policy`

```python
def get_available_tools_policy(environment: Mapping[str, str] | None=None, options: ToolsPolicyOptions | None=None) -> FilesystemPolicyResult:
    ...
```

## `get_user_profile_policy`

```python
def get_user_profile_policy(environment: Mapping[str, str] | None=None) -> FilesystemPolicyResult:
    ...
```

## `get_temporary_files_policy`

```python
def get_temporary_files_policy(environment: Mapping[str, str] | None=None) -> FilesystemPolicyResult:
    ...
```

# Asynchronous operations

Public entrypoint: `mxc.v1.aio`. The same V1 input/result types apply.
Stream methods are awaitable; process handles support `async with`.
See the [SDK guide](../../../../sdk/python/README.md#live-streams-and-asyncio)
for cancellation and terminal drain semantics.

## `deprovision_container`

```python
async def deprovision_container(container_id: ContainerId, options: DeprovisionOptions | None=None) -> LifecycleResult:
    ...
```

## `get_available_backends`

```python
async def get_available_backends() -> tuple[AvailableBackend, ...]:
    ...
```

## `get_platform_support`

```python
async def get_platform_support() -> PlatformSupport:
    ...
```

## `get_telemetry_consent_status`

```python
async def get_telemetry_consent_status() -> TelemetryConsentStatus:
    ...
```

## `probe`

```python
async def probe(request: ContainerRequest | None=None) -> ProbeOutput:
    ...
```

## `provision_container`

```python
async def provision_container(request: ProvisionRequest, options: ProvisionOptions | None=None) -> ProvisionResult:
    ...
```

## `request_telemetry_consent`

```python
async def request_telemetry_consent(presenter: TelemetryConsentPresenter, locale: str | None=None) -> TelemetryConsentOutcome:
    ...
```

## `run`

```python
async def run(request: ContainerRequest, options: RunOptions | None=None) -> ExecutionResult:
    ...
```

## `run_in_container`

```python
async def run_in_container(container_id: ContainerId, request: ExecutionRequest, options: RunInContainerOptions | None=None) -> ExecutionResult:
    ...
```

## `spawn`

```python
async def spawn(request: ContainerRequest, options: SpawnOptions | None=None) -> AsyncMxcProcess:
    ...
```

## `spawn_in_container`

```python
async def spawn_in_container(container_id: ContainerId, request: ExecutionRequest, options: SpawnInContainerOptions | None=None) -> AsyncMxcProcess:
    ...
```

## `spawn_in_container_with_pty`

```python
async def spawn_in_container_with_pty(container_id: ContainerId, request: ExecutionRequest, options: SpawnInContainerWithPtyOptions | None=None) -> AsyncMxcPtyProcess:
    ...
```

## `spawn_with_extended_options`

```python
async def spawn_with_extended_options(request: ContainerRequest, options: SpawnExtendedOptions | None=None) -> AsyncMxcProcess:
    ...
```

## `spawn_with_pty`

```python
async def spawn_with_pty(request: ContainerRequest, options: SpawnWithPtyOptions | None=None) -> AsyncMxcPtyProcess:
    ...
```

## `start_container`

```python
async def start_container(container_id: ContainerId, options: StartOptions | None=None) -> LifecycleResult:
    ...
```

## `stop_container`

```python
async def stop_container(container_id: ContainerId, options: StopOptions | None=None) -> LifecycleResult:
    ...
```

## `validate_deprovision`

```python
async def validate_deprovision(container_id: ContainerId, options: DeprovisionOptions | None=None) -> ValidationResult:
    ...
```

## `validate_process`

```python
async def validate_process(container_id: ContainerId, request: ExecutionRequest, options: SpawnInContainerOptions | None=None) -> ValidationResult:
    ...
```

## `validate_provision`

```python
async def validate_provision(request: ProvisionRequest, options: ProvisionOptions | None=None) -> ValidationResult:
    ...
```

## `validate_start`

```python
async def validate_start(container_id: ContainerId, options: StartOptions | None=None) -> ValidationResult:
    ...
```

## `validate_stop`

```python
async def validate_stop(container_id: ContainerId, options: StopOptions | None=None) -> ValidationResult:
    ...
```

## `withdraw_telemetry_consent`

```python
async def withdraw_telemetry_consent() -> TelemetryConsentOutcome:
    ...
```
